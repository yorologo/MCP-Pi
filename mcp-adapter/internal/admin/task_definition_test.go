package admin

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestAdminDamagedTaskVisibleAndRepairable(t *testing.T) {
	for _, tc := range []struct{ lang, warning, invalidNUL, invalidUnicode string }{
		{"en", "Invalid task definition. Execution is blocked until corrected.", "Task arguments must be valid UTF-8 and contain no NUL bytes", "Task arguments must be a valid Unicode JSON string array"},
		{"es", "Definición de tarea inválida. La ejecución está bloqueada hasta corregirla.", "Los argumentos de la tarea deben tener UTF-8 válido y no contener bytes NUL", "Los argumentos de la tarea deben ser un arreglo JSON de cadenas Unicode válidas"},
		{"pt", "Definição de tarefa inválida. A execução está bloqueada até corrigi-la.", "Os argumentos da tarefa devem usar UTF-8 válido e não conter bytes NUL", "Os argumentos da tarefa devem ser um array JSON de strings Unicode válidas"},
	} {
		t.Run(tc.lang, func(t *testing.T) {
			srv, store := setupTestAdminServer(t)
			ctx := context.Background()
			if err := store.SetSetting(ctx, "admin_language", tc.lang); err != nil {
				t.Fatal(err)
			}
			if _, err := store.DB().Exec(`INSERT INTO project_tasks(target_id,project_id,task_name,argv_json,timeout,enabled) VALUES ('test-target','test-proj','damaged','["echo",null]',0,1)`); err != nil {
				t.Fatal(err)
			}
			f := adminHTTPFixture{srv: srv}
			f.login(t, "testpass")
			path := "/projects/test-target/test-proj/"
			get := f.local(http.MethodGet, path+"edit", nil)
			if get.Code != 200 || !strings.Contains(get.Body.String(), tc.warning) {
				t.Errorf("invalid task not visibly marked: HTTP %d", get.Code)
			}
			form := url.Values{"csrf_token": {extractCSRFToken(get.Body.String())}, "project_revision": {revisionFromPage(get.Body.String(), "project_revision")}, "task_revision": {revisionFromPage(get.Body.String(), "task_revision")}, "task_name": {"damaged"}, "argv_json": {`["echo","private-fixture\u0000"]`}, "timeout": {"10"}, "task_enabled": {"on"}}
			post := f.local(http.MethodPost, path+"task-update", form)
			if post.Code != 302 {
				t.Errorf("invalid submit HTTP %d", post.Code)
			}
			var raw string
			if err := store.DB().QueryRow("SELECT argv_json FROM project_tasks WHERE task_name='damaged'").Scan(&raw); err != nil || raw != `["echo",null]` {
				t.Errorf("invalid update mutated stored task: %v", err)
			}
			get = f.local(http.MethodGet, path+"edit", nil)
			if !strings.Contains(get.Body.String(), tc.invalidNUL) {
				t.Error("invalid NUL error not localized")
			}
			// Adding an invalid encoded command must not silently replace a surrogate.
			form.Set("csrf_token", extractCSRFToken(get.Body.String()))
			form.Set("task_name", "new-task")
			form.Set("argv_json", `["echo","\ud800"]`)
			post = f.local(http.MethodPost, path+"task-add", form)
			if post.Code != 302 {
				t.Errorf("invalid add status %d", post.Code)
			}
			var count int
			if err := store.DB().QueryRow("SELECT count(*) FROM project_tasks WHERE task_name='new-task'").Scan(&count); err != nil || count != 0 {
				t.Errorf("bad add persisted %d %v", count, err)
			}
			get = f.local(http.MethodGet, path+"edit", nil)
			if !strings.Contains(get.Body.String(), tc.invalidUnicode) {
				t.Error("invalid Unicode error not localized")
			}
			form.Set("task_name", "damaged")
			form.Set("csrf_token", extractCSRFToken(get.Body.String()))
			form.Set("argv_json", `["echo","valid"]`)
			post = f.local(http.MethodPost, path+"task-update", form)
			if post.Code != 302 {
				t.Fatalf("repair HTTP %d", post.Code)
			}
			get = f.local(http.MethodGet, path+"edit", nil)
			if get.Code != 200 || strings.Contains(get.Body.String(), tc.warning) {
				t.Error("repaired task still marked")
			}
			project, err := store.GetProject(ctx, "test-target", "test-proj", true)
			if err != nil || project.Tasks["damaged"].Timeout != 10 || len(project.Tasks["damaged"].Argv) != 2 || project.Tasks["damaged"].Argv[1] != "valid" {
				t.Fatalf("repair not persisted: %v", err)
			}
		})
	}
}

func TestProjectInvalidEncodedTaskReportsStoreFailure(t *testing.T) {
	srv, store := setupTestAdminServer(t)
	f := adminHTTPFixture{srv: srv}
	f.login(t, "testpass")
	path := "/projects/test-target/test-proj/edit"
	get := f.local(http.MethodGet, path, nil)
	if get.Code != 200 {
		t.Fatal("fixture unavailable")
	}
	if _, err := store.DB().Exec(`INSERT INTO project_tasks(target_id,project_id,task_name,argv_json,timeout,enabled) VALUES ('test-target','test-proj','damaged','["private-fixture","\ud800"]',30,1)`); err != nil {
		t.Fatal(err)
	}
	get = f.local(http.MethodGet, path, nil)
	if get.Code != 500 || !strings.Contains(get.Body.String(), "Required administrative data is unavailable") || strings.Contains(get.Body.String(), "private-fixture") {
		t.Fatalf("corrupt scope status=%d", get.Code)
	}
	get = f.local(http.MethodGet, "/projects/test-target/missing/edit", nil)
	if get.Code != 404 {
		t.Fatalf("absent project status=%d", get.Code)
	}
	var count int
	if err := store.DB().QueryRow("SELECT count(*) FROM activity WHERE action='get_project' AND error_code='STORE_ERROR' AND success=0 AND detail NOT LIKE '%private-fixture%'").Scan(&count); err != nil || count != 1 {
		t.Fatalf("store failure audit %d %v", count, err)
	}
}
