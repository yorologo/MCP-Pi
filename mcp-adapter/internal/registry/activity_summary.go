package registry

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
)

// RecentExecutionSummary is bounded by the last N activity rows, not by
// matching execution results. It never reads detail (which can contain
// sensitive legacy payloads). No additional index or persisted aggregates.
const RecentActivityLimit = 1000
const RecentActorLimit = 12

type ExecutionCounts struct {
	Attempts     int   `json:"attempts"`
	Outcomes     int   `json:"outcomes"`
	Successes    int   `json:"successes"`
	Failures     int   `json:"failures"`
	Timeouts     int   `json:"timeouts"`
	Unclassified int   `json:"unclassified"`
	Timed        int   `json:"timed"`
	P50MS        int64 `json:"p50_ms"`
	P95MS        int64 `json:"p95_ms"`
	durations    []int64
}

type ExecutionActor struct {
	Actor string `json:"actor"`
	ExecutionCounts
}

type ExecutionSummary struct {
	SampleRows  int              `json:"sample_rows"`
	FirstUTC    string           `json:"first_utc"`
	LastUTC     string           `json:"last_utc"`
	Counts      ExecutionCounts  `json:"counts"`
	Actors      []ExecutionActor `json:"actors"`
	OtherActors int              `json:"other_actors"`
}

func (c *ExecutionCounts) add(attempt, success bool, code string, duration sql.NullInt64) {
	if attempt {
		c.Attempts++
		return
	}
	c.Outcomes++
	if success {
		c.Successes++
	} else {
		c.Failures++
		if code == "SSH_TIMEOUT" {
			c.Timeouts++
		}
		if code == "" {
			c.Unclassified++
		}
	}
	if duration.Valid && duration.Int64 >= 0 {
		c.durations = append(c.durations, duration.Int64)
	}
}

func (c *ExecutionCounts) finish() {
	sort.Slice(c.durations, func(i, j int) bool { return c.durations[i] < c.durations[j] })
	c.Timed = len(c.durations)
	if c.Timed > 0 {
		// Nearest rank, integer arithmetic.
		c.P50MS = c.durations[(c.Timed*50+99)/100-1]
		c.P95MS = c.durations[(c.Timed*95+99)/100-1]
	}
	c.durations = nil
}

func (s *Store) RecentExecutionSummary(ctx context.Context) (ExecutionSummary, error) {
	summary := ExecutionSummary{}
	rows, err := s.db.QueryContext(ctx, `SELECT timestamp,actor,`+activityAction+`,`+activityResult+`,COALESCE(error_code,''),duration_ms
 FROM activity ORDER BY id DESC LIMIT ?`, RecentActivityLimit)
	if err != nil {
		return summary, err
	}
	defer rows.Close()
	byActor := map[string]*ExecutionActor{}
	for rows.Next() {
		var timestamp, actor, action, result, code string
		var duration sql.NullInt64
		if err := rows.Scan(&timestamp, &actor, &action, &result, &code, &duration); err != nil {
			return ExecutionSummary{}, err
		}
		summary.SampleRows++
		if summary.FirstUTC == "" || timestamp < summary.FirstUTC {
			summary.FirstUTC = timestamp
		}
		if summary.LastUTC == "" || timestamp > summary.LastUTC {
			summary.LastUTC = timestamp
		}
		if action != "run_command_attempt" && action != "run_task_attempt" && action != "run_command" && action != "run_task" {
			continue
		}
		if result == "UNKNOWN" {
			return ExecutionSummary{}, fmt.Errorf("invalid recorded execution outcome flag")
		}
		attempt, success := result == "ATTEMPT", result == "PASS"
		group := byActor[actor]
		if group == nil {
			group = &ExecutionActor{Actor: actor}
			byActor[actor] = group
		}
		group.add(attempt, success, code, duration)
		summary.Counts.add(attempt, success, code, duration)
	}
	if err := rows.Err(); err != nil {
		return ExecutionSummary{}, err
	}
	summary.Counts.finish()
	for _, actor := range byActor {
		actor.finish()
		summary.Actors = append(summary.Actors, *actor)
	}
	sort.Slice(summary.Actors, func(i, j int) bool {
		a, b := summary.Actors[i], summary.Actors[j]
		if a.Outcomes != b.Outcomes {
			return a.Outcomes > b.Outcomes
		}
		if a.Attempts != b.Attempts {
			return a.Attempts > b.Attempts
		}
		return a.Actor < b.Actor
	})
	if len(summary.Actors) > RecentActorLimit {
		summary.OtherActors = len(summary.Actors) - RecentActorLimit
		summary.Actors = summary.Actors[:RecentActorLimit]
	}
	return summary, nil
}
