import assert from 'node:assert/strict';

const listeners = {};
const classes = new Set();
const activeElement = {};
let focused = false;

const navigation = {
  classList: {
    add: value => classes.add(value),
    contains: value => classes.has(value),
    toggle: value => classes.has(value) ? classes.delete(value) : classes.add(value),
  },
  contains: element => element === activeElement,
};
const navButton = {
  addEventListener: () => {},
  classList: { add: () => {}, remove: () => {} },
  setAttribute: () => {},
  focus: () => { focused = true; },
};

const projectOptions = [
  { value: '*', dataset: {}, hidden: false, disabled: false },
  { value: 'shared', dataset: { targetId: 'target-a' }, hidden: false, disabled: false },
  { value: 'shared', dataset: { targetId: 'target-b' }, hidden: false, disabled: false },
];
const projectSelect = {
  options: projectOptions,
  selectedIndex: 1,
  value: 'shared',
};
const targetHandlers = {};
const targetSelect = {
  dataset: { projectSelect: 'project-select' },
  value: 'target-a',
  addEventListener: (event, callback) => { targetHandlers[event] = callback; },
};

const accessHandlers = {};
const accessTool = {
  options: [{dataset:{toolScope:'gateway'}},{dataset:{toolScope:'target'}},{dataset:{toolScope:'project'}},{dataset:{toolScope:'project'}}],
  selectedIndex: 0, value: 'health',
  addEventListener: (event, callback) => { accessHandlers[event] = callback; },
};
const accessTarget = {}, accessProject = {}, accessPrivilege = {};
const accessForm = {querySelector: selector => ({'#check-tool':accessTool,'#check-target':accessTarget,'#check-project':accessProject,'#check-privilege':accessPrivilege})[selector]};
const tooltipHandlers = {};
const tooltip = {
  hidden: true,
  addEventListener: (event, callback) => { tooltipHandlers['tooltip:' + event] = callback; },
  contains: () => false,
};
const tooltipTrigger = {
  addEventListener: (event, callback) => { tooltipHandlers[event] = callback; },
  getAttribute: name => name === 'aria-describedby' ? 'grant-tooltip' : null,
  setAttribute: () => {},
};

globalThis.document = {
  activeElement,
  addEventListener: (event, callback) => { listeners[event] = callback; },
  getElementById: id => id === 'primary-navigation'
    ? navigation
    : (id === 'project-select' ? projectSelect : (id === 'grant-tooltip' ? tooltip : null)),
  querySelector: () => navButton,
  querySelectorAll: selector => {
    if (selector === '[data-project-select]') return [targetSelect];
    if (selector === '[data-access-check]') return [accessForm];
    if (selector === '[data-tooltip-trigger]') return [tooltipTrigger];
    return [];
  },
};

await import('./static/app.js');
listeners.DOMContentLoaded();
listeners.keydown({ key: 'Escape' });

assert.deepEqual([accessTarget.disabled,accessProject.disabled,accessPrivilege.disabled],[true,true,true]);
for (const [index,value,expected] of [[1,'target_status',[false,true,true]],[2,'read_file',[false,false,true]],[3,'run_command',[false,false,false]]]) {
  accessTool.selectedIndex=index; accessTool.value=value; accessHandlers.change();
  assert.deepEqual([accessTarget.disabled,accessProject.disabled,accessPrivilege.disabled],expected);
}
assert.equal(typeof tooltipHandlers.focus, 'function', 'Tooltip supports keyboard focus');
assert.equal(typeof tooltipHandlers.click, 'function', 'Tooltip supports touch/click activation');
assert.equal(typeof tooltipHandlers.mouseenter, 'function', 'Tooltip supports hover activation');
tooltipHandlers.focus();
await new Promise(resolve => setTimeout(resolve, 0));
assert.equal(tooltip.hidden, false, 'Keyboard focus opens the tooltip');
listeners.keydown({ key: 'Escape' });
assert.equal(tooltip.hidden, true, 'Escape closes an open tooltip');

assert.equal(focused, true, 'Escape returns focus to the mobile navigation toggle');
assert.equal(classes.has('hidden'), true, 'Escape closes the mobile navigation');


assert.equal(projectOptions[0].disabled, false, 'Wildcard project always remains available');
assert.equal(projectOptions[1].disabled, false, 'Selected Target project remains available');
assert.equal(projectOptions[2].disabled, true, 'Other Target project is disabled');

targetSelect.value = 'target-b';
targetHandlers.change();
assert.equal(projectOptions[1].disabled, true, 'Previous Target project is disabled after Target change');
assert.equal(projectOptions[2].disabled, false, 'New Target project becomes available');
assert.equal(projectSelect.value, '*', 'Invalid Project selection resets to wildcard');

projectSelect.selectedIndex = 0;
targetSelect.value = '*';
targetHandlers.change();
assert.equal(projectOptions[1].disabled, true, 'Global Target scope does not allow a specific Project');
assert.equal(projectOptions[2].disabled, true, 'Global Target scope hides all specific Projects');


const presetModels = [
  { name: 'Read only', capabilities: ['read'] },
  { name: 'Structured operator', capabilities: ['read', 'write', 'tasks'] },
  { name: 'Trusted shell', capabilities: ['read', 'write', 'tasks', 'target_shell'] },
  { name: 'Privileged shell', capabilities: ['read', 'write', 'tasks', 'target_shell', 'target_admin'], highImpact: true },
  { name: 'Gateway diagnostics', capabilities: ['status', 'doctor'] },
  { name: 'Gateway maintenance', capabilities: ['status', 'doctor', 'backup', 'maintenance'] },
  { name: 'Gateway administrator', capabilities: ['admin'] },
  { name: 'All ordinary access', capabilities: ['*'], highImpact: true },
];

const { applyGrantPreset, isHighImpactGrantSelection, summarizeGrantAccess } = globalThis.MCPGrantUI;

const capabilityInputs = [
  { value: 'read', checked: false },
  { value: 'write', checked: false },
  { value: 'tasks', checked: false },
  { value: 'target_shell', checked: false },
  { value: 'target_admin', checked: false },
  { value: 'doctor', checked: false },
];
applyGrantPreset(capabilityInputs, ['read', 'write', 'tasks', 'target_shell'], true);
assert.deepEqual(
  capabilityInputs.filter(input => input.checked).map(input => input.value),
  ['read', 'write', 'tasks', 'target_shell'],
  'Trusted shell preset selects only its real capabilities',
);
applyGrantPreset(capabilityInputs, ['read', 'write', 'tasks'], false);
assert.deepEqual(
  capabilityInputs.filter(input => input.checked).map(input => input.value),
  ['target_shell'],
  'Clearing an overlapping preset updates the same underlying capability state',
);

assert.equal(isHighImpactGrantSelection(['read', 'target_admin']), true, 'target_admin is high impact');
assert.equal(isHighImpactGrantSelection(['*']), true, 'wildcard ordinary access is high impact');
assert.equal(isHighImpactGrantSelection(['read', 'write']), false, 'ordinary structured capabilities are not high impact');

assert.deepEqual(
  summarizeGrantAccess(['read', 'write', 'tasks', 'target_shell'], presetModels).map(item => item.name),
  ['Trusted shell'],
  'Summary prefers the most specific preset over contained presets',
);
assert.deepEqual(
  summarizeGrantAccess(['read', 'write', 'tasks', 'target_shell', 'doctor'], presetModels).map(item => item.name),
  ['Trusted shell', 'doctor'],
  'Summary keeps residual capabilities visible',
);
assert.deepEqual(
  summarizeGrantAccess(['read', 'write', 'tasks', 'target_shell', 'target_admin'], presetModels).map(item => item.name),
  ['Privileged shell'],
  'Privileged shell summarizes its full capability set',
);

// Polling must not submit a request while the page is hidden, including after
// HTMX replaces the Activity results node. Other requests remain unaffected.
let prevented=0;
const pollEvent=()=>({detail:{elt:{dataset:{activityLive:'true'}}},preventDefault:()=>prevented++});
document.hidden=true;
listeners['htmx:beforeRequest'](pollEvent());
listeners['htmx:beforeRequest'](pollEvent());
assert.equal(prevented,2,'hidden activity refresh cancelled');
listeners['htmx:beforeRequest']({detail:{elt:{dataset:{}}},preventDefault:()=>prevented++});
assert.equal(prevented,2,'other requests are not cancelled');
document.hidden=false;
listeners['htmx:beforeRequest'](pollEvent());
assert.equal(prevented,2,'visible activity refresh allowed');

// A failed background read leaves the last result in place and delays polling.
// Session expiration stops automatic requests until the user reloads.
const warning = {hidden:true,querySelector:()=>warningText};
const warningText = {textContent:''};
const liveNode = {dataset:{activityLive:'true',staleMessage:'stale',authMessage:'expired'},querySelector:()=>warning};
const liveEvent = status=>({detail:{elt:liveNode,xhr:{status}},preventDefault:()=>prevented++});
listeners['htmx:sendError'](liveEvent(0));
assert.equal(warning.hidden,false);
assert.equal(warningText.textContent,'stale');
assert.ok(Number(liveNode.dataset.refreshAfter)>Date.now());
let previousPrevented=prevented;
listeners['htmx:beforeRequest'](liveEvent(0));
assert.equal(prevented,previousPrevented+1);
liveNode.dataset.refreshAfter='0';
previousPrevented=prevented;
listeners['htmx:beforeRequest'](liveEvent(0));
assert.equal(prevented,previousPrevented);
listeners['htmx:responseError'](liveEvent(401));
assert.equal(warningText.textContent,'expired');
assert.equal(liveNode.dataset.refreshPaused,'true');
liveNode.dataset.refreshAfter='0';
listeners['htmx:beforeRequest'](liveEvent(0));
assert.equal(prevented,previousPrevented+1);

// Table preferences are URL input, not CSS selector syntax. A malformed sort
// key must not abort initialization or prevent usable controls on the page.
const previousQueryAll = document.querySelectorAll;
const testHeader = key => ({
  dataset: {sortKey:key}, textContent:key, attributes:{},
  appendChild(button){this.button=button;},
  setAttribute(name,value){this.attributes[name]=value;},
  querySelector(){return this.button?.child;},
});
const tableHeaders=[testHeader('id'),testHeader('count')];
tableHeaders.forEach(header=>{header.parentElement={children:tableHeaders};});
tableHeaders[1].dataset.sortType='number';
const testTableRows=[10,2].map(count=>({dataset:{},children:[{dataset:{},textContent:'item'},{dataset:{},textContent:String(count)}]}));
let renderedRows=[];
const tableFixture={
  tBodies:[{querySelectorAll:()=>testTableRows,appendChild(row){renderedRows.push(row);}}], dataset:{},
  querySelectorAll:selector=>selector==='th[data-sort-key]'?tableHeaders:[],
  querySelector:selector=>{
    const match=/^th\[data-sort-key="([^"\\]*)"\]$/.exec(selector);
    if(!match) throw new SyntaxError('Invalid CSS selector: '+selector);
    return tableHeaders.find(header=>header.dataset.sortKey===match[1])||null;
  },
};
document.createElement=()=>({setAttribute(){},addEventListener(){},appendChild(child){this.child=child;}});
document.querySelectorAll=selector=>selector==='table[data-admin-table]'?[tableFixture]:previousQueryAll(selector);
for(const [requested,expected] of [['"',''],['unknown',''],['count','count']]){
  const url=new URL('https://fixture.invalid/targets');
  url.searchParams.set('sort',requested);url.searchParams.set('dir','asc');
  globalThis.window={location:url,history:{replaceState(_state,_title,value){window.location=new URL(value);}}};
  renderedRows=[];
  assert.doesNotThrow(()=>listeners.DOMContentLoaded(),`sort preference ${requested} should be recoverable`);
  assert.equal(window.location.searchParams.get('sort')||'',expected);
  assert.equal(tableHeaders[1].attributes['aria-sort'],expected?'ascending':'none');
  assert.deepEqual(renderedRows.map(row=>row.children[1].textContent),expected?['2','10']:['10','2']);
}
