import assert from "node:assert/strict";
import { connectBrowser } from "./browser-cdp.mjs";

// Only a disposable loopback httptest fixture may be used by this test.
// No real appliance, credentials or connector are involved.
const [debuggerURL, origin] = process.argv.slice(2);
assert.equal(new URL(origin).hostname, "127.0.0.1");
const browser = await connectBrowser(debuggerURL);
const {call,evaluate,exceptions} = browser;
const sleep = ms => new Promise(resolve => setTimeout(resolve,ms));
async function waitFor(path, selector, language) {
  for (let attempt=0; attempt<120; attempt++) {
    const ready=await evaluate(`location.origin === ${JSON.stringify(origin)} && location.pathname === ${JSON.stringify(path)} && document.readyState === "complete" && !!document.querySelector(${JSON.stringify(selector)}) && (!${JSON.stringify(language || "")} || document.documentElement.lang === ${JSON.stringify(language || "")})`);
    if (ready) return;
    await sleep(50);
  }
  throw new Error(`Admin page did not become ready: ${path} / ${selector} / ${language || ""}; actual: ${await evaluate("location.pathname + ' ' + document.body.innerText.slice(0,800)")}`);
}
async function navigate(path,selector,language){
  await call("Page.navigate",{url:origin+path});
  await waitFor(path,selector,language);
}
async function chooseLanguage(language,returnPath){
  await evaluate(`document.querySelector("#admin-language").value=${JSON.stringify(language)}; document.querySelector('form[action="/language"]').requestSubmit()`);
  await waitFor(returnPath,"#admin-language",language);
}
async function assertLayout(width,page,lang) {
  const result=await evaluate(`({actual:document.documentElement.scrollWidth, viewport:document.documentElement.clientWidth, main:!!document.querySelector("main"), images:Array.from(document.images).every(i=>i.complete&&i.naturalWidth>0)})`);
  assert.ok(result.actual<=result.viewport,`${width}/${page}/${lang}: horizontal overflow ${result.actual}/${result.viewport}`);
  assert.ok(result.main&&result.images,`${page}: layout or branding failed`);
}
try {
  // Initial locale before entering any bootstrap credentials.
  await call("Network.enable");
  await call("Network.clearBrowserCookies");
  await call("Emulation.setDeviceMetricsOverride",{width:390,height:900,deviceScaleFactor:1,mobile:false});
  await navigate("/setup","#admin-language","en");
  await chooseLanguage("es","/setup");
  assert.match(await evaluate("document.querySelector('h1').textContent"),/Configuración inicial/);
  await assertLayout(390,"setup","es");
  await evaluate(`document.querySelector("#bootstrap_token").value="browser-fixture-token"; document.querySelector("#password").value="browser-fixture-password"; document.querySelector("#password_confirm").value="browser-fixture-password"; document.querySelector('form[action="/setup"]').requestSubmit()`);
  await waitFor("/login","#username","es");
  await evaluate(`document.querySelector("#username").value="admin";document.querySelector("#password").value="browser-fixture-password";document.querySelector('form[action^="/login"]').requestSubmit()`);
  await waitFor("/dashboard","main","es");
  await navigate("/settings","#admin-language","es");
  await chooseLanguage("pt","/settings");
  assert.match(await evaluate("document.querySelector('h1').textContent"),/Segurança e configurações/);
  // Exercise the actual new write-only form with synthetic credentials.
  await navigate("/connections/chatgpt","#tunnel-key","pt");
  assert.equal(await evaluate('document.querySelector("#tunnel-key").value'),"");
  assert.equal(await evaluate('document.querySelector("#tunnel-key").type'),"password");
  await evaluate(`document.querySelector("#tunnel-id").value="browser-fixture-id";document.querySelector("#tunnel-key").value="browser-fixture-key";document.querySelector("#current-password").value="browser-fixture-password";document.querySelector('form[action="/connections/chatgpt"]').requestSubmit()`);
  for(let attempt=0;attempt<120;attempt++){
    if(await evaluate('document.readyState==="complete" && document.querySelector("#tunnel-key")?.value==="" && document.body.innerText.includes("Configuração do túnel salva")'))break;
    if(attempt===119)throw new Error("tunnel configuration result not shown");
    await sleep(50);
  }
  assert.equal(await evaluate('document.documentElement.outerHTML.includes("browser-fixture-key")'),false);
  await navigate("/settings","#admin-language","pt");
  await chooseLanguage("en","/settings");
  async function submitForm(selector, values, path, expected) {
    await evaluate(`(()=>{const form=document.querySelector(${JSON.stringify(selector)}); if(!form)throw Error("form missing"); for(const [name,value] of Object.entries(${JSON.stringify(values)})){const field=form.elements.namedItem(name); if(!field)throw Error("missing field "+name); if(field.type==="checkbox")field.checked=value;else field.value=value;field.dispatchEvent(new Event("change",{bubbles:true}));} form.requestSubmit();})()`);
    await waitFor(path,expected,"en");
  }
  // Rendered settings precondition must survive actual browser submission,
  // and stale input must not undo a more recent safety limit.
  const settingsForm='form:has(input[name="settings_revision"])';
  const settingsField=settingsForm+' input[name="settings_revision"]';
  const oldSettingsRevision=await evaluate(`document.querySelector(${JSON.stringify(settingsField)}).value`);
  assert.match(oldSettingsRevision,/^[a-f0-9]{64}$/);
  const originalWriteLimit=await evaluate('document.querySelector("#max-write-bytes").value');
  await evaluate(`document.querySelector("#max-write-bytes").value="8192";document.querySelector(${JSON.stringify(settingsForm)}).requestSubmit()`);
  for(let attempt=0;attempt<120;attempt++){
    if(await evaluate(`document.readyState==="complete" && document.querySelector(${JSON.stringify(settingsField)})?.value!==${JSON.stringify(oldSettingsRevision)} && document.body.innerText.includes("Settings saved successfully.")`))break;
    if(attempt===119)throw new Error("fresh Settings revision did not commit");
    await sleep(50);
  }
  const restrictedSettingsRevision=await evaluate(`document.querySelector(${JSON.stringify(settingsField)}).value`);
  assert.equal(await evaluate('document.querySelector("#max-write-bytes").value'),"8192");
  await evaluate(`document.querySelector(${JSON.stringify(settingsField)}).value=${JSON.stringify(oldSettingsRevision)};document.querySelector("#max-write-bytes").value=${JSON.stringify(originalWriteLimit)};document.querySelector(${JSON.stringify(settingsForm)}).requestSubmit()`);
  for(let attempt=0;attempt<120;attempt++){
    if(await evaluate('document.readyState==="complete" && document.body.innerText.includes("Settings changed in another request.")'))break;
    if(attempt===119)throw new Error("stale Settings revision did not show conflict");
    await sleep(50);
  }
  assert.equal(await evaluate(`document.querySelector(${JSON.stringify(settingsField)}).value`),restrictedSettingsRevision);
  assert.equal(await evaluate('document.querySelector("#max-write-bytes").value'),"8192");
  console.log("ADMIN_SETTINGS_REVISION_PASS");
  const targetForm='form:has(#target-id)';
  await navigate("/targets/add","#target-id","en");
  await submitForm(targetForm,{id:"journey-target",display_name:"Journey target",platform:"linux",port:"1",host:"",user:"fixture",privilege_policy:"never"},"/targets/add",'[role="alert"]');
  assert.equal(await evaluate('document.querySelector("#target-id").value'),"journey-target");
  assert.equal(await evaluate('document.querySelector("#target-port").value'),"1");
  await submitForm(targetForm,{host:"127.0.0.1"},"/targets/journey-target/edit","#target-display-name");
  assert.match(await evaluate('document.querySelector("#gateway-public-key").value'),/^ssh-ed25519 /);
  assert.match(await evaluate('document.querySelector("#gateway-key-fingerprint").value'),/^SHA256:/);
  assert.match(await evaluate('document.querySelector("#gateway-install-command").value'),/authorized_keys/);
  // Force clipboard unavailable to exercise the manual-selection fallback.
  await evaluate('Object.defineProperty(navigator,"clipboard",{configurable:true,value:undefined});window.fixtureCopy=document.execCommand;document.execCommand=()=>false;document.querySelector(\'[data-copy-field="gateway-public-key"]\').click()');
  assert.equal(await evaluate('document.activeElement.id'),"gateway-public-key");
  assert.equal(await evaluate('document.querySelector("#gateway-public-key").selectionEnd'),await evaluate('document.querySelector("#gateway-public-key").value.length'));
  assert.equal(await evaluate(`document.querySelector('[data-copy-field="gateway-public-key"]').nextElementSibling.textContent`),"Selected. Copy manually.");
  await evaluate('delete navigator.clipboard;document.execCommand=window.fixtureCopy;delete window.fixtureCopy');
  await assertLayout(390,"target-setup","en");
  // Configuration GET is local-only; an explicit diagnostic POST shows the
  // result once, with edit forms still targeting the canonical edit route.
  assert.ok(await evaluate('document.body.innerText.includes("Remote identity not checked") && document.body.innerText.includes("Connection and privilege state not checked.")'));
  const inspectForm='form[action="/targets/journey-target/ssh/inspect"]';
  const connectionForm='form[action="/targets/journey-target/test"]';
  const editSelector='form[action="/targets/journey-target/edit"]';
  assert.match(await evaluate(`document.querySelector(${JSON.stringify(inspectForm+' input[name="target_revision"]')}).value`),/^[a-f0-9]{64}$/);
  await submitForm(inspectForm,{},"/targets/journey-target/ssh/inspect","#ssh-identity-heading");
  assert.ok(await evaluate('document.body.innerText.includes("Identity unavailable") || document.body.innerText.includes("SSH identity inspection is unavailable")'));
  await assertLayout(390,"explicit-host-identity","en");
  assert.ok(await evaluate(`!!document.querySelector(${JSON.stringify(editSelector)})`));
  await navigate("/targets/journey-target/edit","#privilege-heading","en");
  assert.ok(await evaluate('document.body.innerText.includes("Remote identity not checked")'));
  await submitForm(connectionForm,{},"/targets/journey-target/test","#privilege-heading");
  assert.ok(await evaluate('document.body.innerText.includes("Connection test failed") && document.body.innerText.includes("Privilege state is unavailable")'));
  await assertLayout(390,"explicit-connection","en");
  assert.ok(await evaluate(`!!document.querySelector(${JSON.stringify(editSelector)})`));
  await navigate("/targets/journey-target/edit","#privilege-heading","en");
  assert.ok(await evaluate('document.body.innerText.includes("Connection and privilege state not checked.")'));
  console.log("ADMIN_TARGET_EXPLICIT_DIAGNOSTICS_PASS");
  // Explicit SSH trust confirmation binds both displayed revisions. A
  // synthetic keyscan on a documentation address is supplied by the Go fixture.
  await navigate("/targets/add","#target-id","en");
  await submitForm(targetForm,{id:"journey-trust",display_name:"Journey SSH trust",platform:"linux",port:"22",host:"192.0.2.101",user:"fixture",privilege_policy:"never",enabled:false},"/targets/journey-trust/edit","#ssh-identity-heading");
  const trustPage="/targets/journey-trust/edit";
  const trustInspect='form[action="/targets/journey-trust/ssh/inspect"]';
  const trustForm='form[action="/targets/journey-trust/ssh/trust"]';
  const untrustForm='form[action="/targets/journey-trust/ssh/untrust"]';
  await submitForm(trustInspect,{},"/targets/journey-trust/ssh/inspect","#presented-fingerprint");
  const oldTrust=await evaluate(`Object.fromEntries(new FormData(document.querySelector(${JSON.stringify(trustForm)})))`);
  assert.equal(oldTrust.replace,"1");
  assert.match(oldTrust.target_revision,/^[a-f0-9]{64}$/);
  assert.match(oldTrust.pin_revision,/^[a-f0-9]{64}$/);
  await submitForm(untrustForm,{},trustPage,"#ssh-identity-heading");
  for(let i=0;i<120;i++){
    if(await evaluate('document.readyState==="complete" && document.body.innerText.includes("No local SSH host key is pinned.")'))break;
    if(i===119)throw Error("local untrust was not reflected");
    await sleep(50);
  }
  await evaluate(`(()=>{const stale=${JSON.stringify(oldTrust)};stale.csrf_token=document.querySelector('input[name="csrf_token"]').value;const form=document.createElement('form'); form.method='POST'; form.action='/targets/journey-trust/ssh/trust'; for(const [name,value] of Object.entries(stale)){const field=document.createElement('input');field.type='hidden';field.name=name;field.value=value;form.append(field);} document.body.append(form);form.requestSubmit();})()`);
  for(let i=0;i<120;i++){
    if(await evaluate('document.readyState==="complete" && document.body.innerText.includes("Pinned SSH identities changed since inspection.")'))break;
    if(i===119)throw Error("stale SSH confirmation did not show conflict");
    await sleep(50);
  }
  assert.ok(await evaluate('document.body.innerText.includes("No local SSH host key is pinned.") && !document.querySelector("#presented-fingerprint")'));
  await submitForm(trustInspect,{},"/targets/journey-trust/ssh/inspect","#presented-fingerprint");
  const freshlyReviewedFingerprint=await evaluate('document.querySelector("#presented-fingerprint").value');
  await submitForm(trustForm,{},trustPage,"#pinned-key-1");
  assert.equal(await evaluate('document.querySelector("#pinned-key-1").value'),freshlyReviewedFingerprint);
  console.log("ADMIN_SSH_TRUST_REVISION_PASS");


  await navigate("/targets/add","#target-id","en");
  await submitForm(targetForm,{id:"journey-adb",display_name:"Journey Android",platform:"android-adb",enabled:true},"/targets/journey-adb/edit","#adb-heading");
  assert.equal(await evaluate('document.querySelector("#adb-version-command").value'),"adb version");
  assert.ok(await evaluate('document.querySelector("#adb-heading").parentElement.innerText.includes("not Termux on your phone")'));
  // The real prerequisite observation may differ on a runner with ADB.
  // In any blocked state no pairing code may be requested.
  if(await evaluate('!!document.querySelector("#adb-guide-blocked")')){
    assert.equal(await evaluate('!!document.querySelector("#adb-pair-command")'),false);
  }else{
    assert.match(await evaluate('document.querySelector("#adb-pair-command").value'),/adb pair PHONE_IP:PAIRING_PORT/);
    assert.equal(await evaluate('document.querySelector("#adb-pair-command").closest("details").open'),false);
  }
  // Verify the modern clipboard result and rejection without using any
  // credential or actual key in these synthetic clipboard calls.
  await evaluate(`window.fixtureClipboardText="";
    Object.defineProperty(navigator,"clipboard",{configurable:true,value:{writeText:async text=>{window.fixtureClipboardText=text}}});
    document.querySelector('[data-copy-field="adb-version-command"]').click()`);
  assert.equal(await evaluate("window.fixtureClipboardText"),"adb version");
  assert.equal(await evaluate(`document.querySelector('[data-copy-field="adb-version-command"]').nextElementSibling.textContent`),"Copied");
  await evaluate(`Object.defineProperty(navigator,"clipboard",{configurable:true,value:{writeText:async()=>{throw new Error("denied")}}});
    window.fixtureCopy=document.execCommand;document.execCommand=()=>false;
    document.querySelector('[data-copy-field="adb-version-command"]').click()`);
  assert.equal(await evaluate(`document.querySelector('[data-copy-field="adb-version-command"]').nextElementSibling.textContent`),"Selected. Copy manually.");
  await evaluate('document.execCommand=window.fixtureCopy;delete window.fixtureCopy;delete window.fixtureClipboardText');
  // Emulate the HTTP Clipboard API absence. Exercise a real trusted click,
  // then paste into a disposable ordinary text area rather than inferring
  // clipboard contents from selection or the status string.
  await evaluate(`Object.defineProperty(navigator,"clipboard",{configurable:true,value:undefined});
  const paste=document.createElement("textarea");paste.id="fixture-paste";document.querySelector("#adb-version-command").after(paste);
  document.querySelector('[data-copy-field="adb-version-command"]').scrollIntoView({block:"center"});`);
  const copyPoint=await evaluate(`(()=>{const r=document.querySelector('[data-copy-field="adb-version-command"]').getBoundingClientRect();return {x:r.x+r.width/2,y:r.y+r.height/2}})()`);
  await call("Emulation.setTouchEmulationEnabled",{enabled:true,maxTouchPoints:1});
  await call("Input.dispatchTouchEvent",{type:"touchStart",touchPoints:[copyPoint]});
  await call("Input.dispatchTouchEvent",{type:"touchEnd",touchPoints:[]});
  await sleep(100);
  await call("Emulation.setTouchEmulationEnabled",{enabled:false});
  assert.equal(await evaluate(`document.querySelector('[data-copy-field="adb-version-command"]').nextElementSibling.textContent`),"Copied");
  await evaluate('document.querySelector("#fixture-paste").focus()');
  await call("Input.dispatchKeyEvent",{type:"rawKeyDown",key:"v",code:"KeyV",windowsVirtualKeyCode:86,modifiers:2,commands:["Paste"]});
  await call("Input.dispatchKeyEvent",{type:"keyUp",key:"v",code:"KeyV",windowsVirtualKeyCode:86,modifiers:2});
  for(let attempt=0;attempt<20;attempt++){if(await evaluate('document.querySelector("#fixture-paste").value==="adb version"'))break;await sleep(50);}
  assert.equal(await evaluate('document.querySelector("#fixture-paste").value'),"adb version");
  await evaluate('document.querySelector("#fixture-paste").remove();delete navigator.clipboard');
  console.log("ADMIN_ADB_CLIPBOARD_PASTE_PASS");
  assert.equal(await evaluate('!!document.querySelector("input[name=pairing_code]")'),false);
  await assertLayout(390,"adb-guide","en");
  console.log("ADMIN_CONNECTION_GUIDE_PASS");
  // ADB configuration is an independent, revision-bound operation.
  // This selector is synthetic; no daemon, pairing or device is involved.
  const adbForm='form[action="/targets/journey-adb/adb"]';
  const adbField=adbForm+' input[name="target_revision"]';
  const initialADBRevision=await evaluate(`document.querySelector(${JSON.stringify(adbField)}).value`);
  assert.match(initialADBRevision,/^[a-f0-9]{64}$/);
  await submitForm(adbForm,{adb_serial:"adb-BrowserFixture._adb-tls-connect._tcp",adb_enabled:true},"/targets/journey-adb/edit","#adb-heading");
  for(let i=0;i<120;i++){
    if(await evaluate(`document.readyState==="complete" && document.querySelector(${JSON.stringify(adbField)})?.value!==${JSON.stringify(initialADBRevision)} && document.querySelector("#target-adb-enabled")?.checked`))break;
    if(i===119)throw Error("fresh ADB save not observed");
    await sleep(50);
  }
  const enabledADBRevision=await evaluate(`document.querySelector(${JSON.stringify(adbField)}).value`);
  await submitForm(adbForm,{adb_enabled:false},"/targets/journey-adb/edit","#adb-heading");
  for(let i=0;i<120;i++){
    if(await evaluate(`document.readyState==="complete" && document.querySelector(${JSON.stringify(adbField)})?.value!==${JSON.stringify(enabledADBRevision)} && document.querySelector("#target-adb-enabled")?.checked===false`))break;
    if(i===119)throw Error("fresh ADB disable not observed");
    await sleep(50);
  }
  const revokedADBRevision=await evaluate(`document.querySelector(${JSON.stringify(adbField)}).value`);
  await submitForm(adbForm,{target_revision:enabledADBRevision,adb_enabled:true},"/targets/journey-adb/edit","#adb-heading");
  for(let i=0;i<120;i++){
    if(await evaluate('document.readyState==="complete" && document.body.innerText.includes("Target configuration changed in another request.")'))break;
    if(i===119)throw Error("stale ADB save did not show conflict");
    await sleep(50);
  }
  assert.equal(await evaluate(`document.querySelector(${JSON.stringify(adbField)}).value`),revokedADBRevision);
  assert.equal(await evaluate('document.querySelector("#target-adb-enabled").checked'),false);
  assert.equal(await evaluate('document.querySelector("#target-adb-serial").value'),"adb-BrowserFixture._adb-tls-connect._tcp");
  console.log("ADMIN_ADB_REVISION_PASS");

  // Invalid sort preferences in a shared URL must not disable the table UI.
  await call("Page.navigate",{url:origin+"/targets?sort=%22&dir=asc"});
  await waitFor("/targets",'input[type="search"]',"en");
  assert.equal(await evaluate('new URLSearchParams(location.search).has("sort")'),false);
  await evaluate(`document.querySelector('th[data-sort-key="target"] button').click()`);
  assert.equal(await evaluate(`document.querySelector('th[data-sort-key="target"]').getAttribute("aria-sort")`),"ascending");
  // Actual Target control: a submitted revision is bound to the visible row
  // and cannot invert a newer state when replayed from another tab.
  const targetToggle='form[action="/targets/journey-target/toggle"]';
  const revisionField=targetToggle+' input[name="target_revision"]';
  const originalTargetRevision=await evaluate(`document.querySelector(${JSON.stringify(revisionField)}).value`);
  assert.match(originalTargetRevision,/^[a-f0-9]{64}$/);
  await evaluate(`document.querySelector(${JSON.stringify(targetToggle)}).requestSubmit()`);
  await waitFor("/targets",targetToggle+' button:not([data-confirm])',"en");
  const restrictedTargetRevision=await evaluate(`document.querySelector(${JSON.stringify(revisionField)}).value`);
  assert.match(restrictedTargetRevision,/^[a-f0-9]{64}$/);
  assert.notEqual(restrictedTargetRevision,originalTargetRevision);
  await evaluate(`document.querySelector(${JSON.stringify(revisionField)}).value=${JSON.stringify(originalTargetRevision)};document.querySelector(${JSON.stringify(targetToggle)}).requestSubmit()`);
  for(let attempt=0;attempt<120;attempt++){
    if(await evaluate('document.readyState==="complete" && document.body.innerText.includes("Target configuration changed in another request.")'))break;
    if(attempt===119)throw new Error("stale Target revision did not show conflict");
    await sleep(50);
  }
  assert.equal(await evaluate(`document.querySelector(${JSON.stringify(revisionField)}).value`),restrictedTargetRevision);
  assert.equal(await evaluate(`!!document.querySelector(${JSON.stringify(targetToggle+' button[data-confirm]')})`),false);
  await evaluate(`document.querySelector(${JSON.stringify(targetToggle)}).requestSubmit()`);
  await waitFor("/targets",targetToggle+' button[data-confirm]',"en");
  console.log("ADMIN_TARGET_REVISION_PASS");
  await navigate("/projects/add","#project-id","en");
  await submitForm('form:has(#project-id)',{target_id:"journey-target",id:"journey-project",display_name:"Journey project",root:"/srv/fixture",read:true,write:false,enabled:true},"/projects",'a[href="/projects/journey-target/journey-project/edit"]');
  await navigate("/clients/add","#client-id","en");
  await submitForm('form:has(#client-id)',{id:"journey-client",display_name:"Journey client",provider:"fixture",protocol:"mcp",enabled:true},"/clients",'a[href="/clients/journey-client/grants"]');
  // Client and Task controls must use the exact rendered precondition.
  // Exercise fresh changes and a stale replay without making any real agent
  // or remote command available to the disposable browser fixture.
  const clientToggle='form[action="/clients/journey-client/toggle"]';
  const clientField=clientToggle+' input[name="client_revision"]';
  const originalClientRevision=await evaluate(`document.querySelector(${JSON.stringify(clientField)}).value`);
  assert.match(originalClientRevision,/^[a-f0-9]{64}$/);
  await evaluate(`document.querySelector(${JSON.stringify(clientToggle)}).requestSubmit()`);
  await waitFor("/clients",clientToggle+' button:not([data-confirm])',"en");
  const restrictedClientRevision=await evaluate(`document.querySelector(${JSON.stringify(clientField)}).value`);
  assert.notEqual(restrictedClientRevision,originalClientRevision);
  await evaluate(`document.querySelector(${JSON.stringify(clientField)}).value=${JSON.stringify(originalClientRevision)};document.querySelector(${JSON.stringify(clientToggle)}).requestSubmit()`);
  async function waitForConflict(text){
    for(let i=0;i<120;i++){
      if(await evaluate(`document.readyState==="complete" && document.body.innerText.includes(${JSON.stringify(text)})`))return;
      await sleep(50);
    }
    throw Error("Missing conflict: "+text);
  }
  await waitForConflict("Client configuration changed in another request.");
  assert.equal(await evaluate(`document.querySelector(${JSON.stringify(clientField)}).value`),restrictedClientRevision);
  await evaluate(`document.querySelector(${JSON.stringify(clientToggle)}).requestSubmit()`);
  await waitFor("/clients",clientToggle+' button[data-confirm]',"en");
  const taskPage="/projects/journey-target/journey-project/edit";
  const taskAdd='form[action$="/task-add"]', taskUpdate='form[action$="/task-update"]';
  await navigate(taskPage,taskAdd,"en");
  await submitForm(taskAdd,{task_name:"verify",argv_json:'["echo","fixture"]',timeout:"30",task_enabled:true},taskPage,taskUpdate+' input[name="task_revision"]');
  const taskField=taskUpdate+' input[name="task_revision"]';
  const originalTaskRevision=await evaluate(`document.querySelector(${JSON.stringify(taskField)}).value`);
  assert.match(originalTaskRevision,/^[a-f0-9]{64}$/);
  await submitForm(taskUpdate,{task_enabled:false},taskPage,taskUpdate+' input[name="task_enabled"]:not([checked])');
  const restrictedTaskRevision=await evaluate(`document.querySelector(${JSON.stringify(taskField)}).value`);
  assert.notEqual(restrictedTaskRevision,originalTaskRevision);
  await evaluate(`(()=>{const f=document.querySelector(${JSON.stringify(taskUpdate)});f.elements.namedItem("task_revision").value=${JSON.stringify(originalTaskRevision)};f.elements.namedItem("task_enabled").checked=true;f.requestSubmit()})()`);
  await waitForConflict("Task configuration changed in another request.");
  assert.equal(await evaluate(`document.querySelector(${JSON.stringify(taskField)}).value`),restrictedTaskRevision);
  assert.equal(await evaluate(`document.querySelector(${JSON.stringify(taskUpdate+' input[name="task_enabled"]')}).checked`),false);
  console.log("ADMIN_CLIENT_TASK_REVISION_PASS");
  await navigate("/clients/journey-client/grants","#grant-form","en");
  async function checkRead(allowed) {
    await submitForm('form[action$="/grants/check"]',{target_id:"journey-target",project_id:"journey-project",tool_name:"read_file"},"/clients/journey-client/grants/check",'.font-semibold.'+(allowed?'text-emerald-300':'text-rose-300'));
    assert.ok(await evaluate(`document.querySelector('form[action$="/grants/check"]').innerText.includes(${JSON.stringify(allowed?"ALLOWED":"DENIED")})`));
  }
  await checkRead(false);
  await navigate("/clients/journey-client/grants","#grant-form","en");
  await evaluate('document.querySelector("#grant-target").value="journey-target";document.querySelector("#grant-target").dispatchEvent(new Event("change",{bubbles:true}));document.querySelector("#grant-project").value="journey-project";document.querySelector("#capability-read").click();document.querySelector("#grant-form").requestSubmit()');
  await waitFor("/clients/journey-client/grants",'form[action$="/status"]',"en");
  await checkRead(true);
  assert.ok(await evaluate('document.body.innerText.includes("Reachability and execution are not verified.")'));
  // Only the actual tool scope is selectable; policy success does not
  // imply network or path reachability.
  await evaluate('document.querySelector("#check-tool").value="health";document.querySelector("#check-tool").dispatchEvent(new Event("change",{bubbles:true}))');
  assert.deepEqual(await evaluate('[document.querySelector("#check-target").disabled,document.querySelector("#check-project").disabled,document.querySelector("#check-privilege").disabled]'),[true,true,true]);
  await evaluate('document.querySelector("#check-tool").value="target_status";document.querySelector("#check-tool").dispatchEvent(new Event("change",{bubbles:true}))');
  assert.deepEqual(await evaluate('[document.querySelector("#check-target").disabled,document.querySelector("#check-project").disabled,document.querySelector("#check-privilege").disabled]'),[false,true,true]);
  await navigate(taskPage,'#read',"en");
  await submitForm('form:has(#read)',{read:false},"/projects",'a[href="/projects/journey-target/journey-project/edit"]');
  await navigate(taskPage,'#read:not([checked])',"en");
  assert.equal(await evaluate('document.querySelector("#read").checked'),false);
  await navigate("/clients/journey-client/grants","#grant-form","en");
  await checkRead(false);
  assert.ok(await evaluate('document.body.innerText.includes("Read capability is disabled for this project")'));
  await navigate(taskPage,'#read',"en");
  await submitForm('form:has(#read)',{read:true},"/projects",'a[href="/projects/journey-target/journey-project/edit"]');
  await navigate(taskPage,'#read[checked]',"en");
  assert.equal(await evaluate('document.querySelector("#read").checked'),true);
  await navigate("/clients/journey-client/grants","#grant-form","en");
  await checkRead(true);
  console.log("ADMIN_EFFECTIVE_ACCESS_PARITY_PASS");
  await navigate("/clients",clientToggle,"en");
  assert.equal(await evaluate(`document.querySelector('th[data-sort-key="capabilities"]').textContent.trim()`),"Configured capabilities");
  assert.equal(await evaluate(`document.querySelector(${JSON.stringify(clientToggle)}).closest("tr").cells[4].innerText.trim()`),"read");
  await navigate("/clients/journey-client/grants",'form[action$="/status"]',"en");
  await evaluate(`document.querySelector('form[action$="/status"]').requestSubmit()`);
  await waitFor("/clients/journey-client/grants",'button[role="checkbox"][aria-checked="false"]',"en");
  await checkRead(false);
  await navigate("/clients",clientToggle,"en");
  assert.equal(await evaluate(`document.querySelector(${JSON.stringify(clientToggle)}).closest("tr").cells[4].innerText.trim()`),"No active grants");
  console.log("ADMIN_CLIENT_INVENTORY_PASS");
  await navigate("/maintenance",'form[action="/maintenance/backup"]',"en");
  await evaluate(`document.querySelector('form[action="/maintenance/backup"]').requestSubmit()`);
  await waitFor("/maintenance",'form[action="/maintenance/verify-backup"]',"en");
  await evaluate(`document.querySelector('form[action="/maintenance/verify-backup"]').requestSubmit()`);
  await waitFor("/maintenance/verify-backup","h2.text-emerald-300","en");
  assert.match(await evaluate("document.body.innerText"),/SQLite integrity verified/);
  console.log("ADMIN_OPERATOR_JOURNEY_PASS");
  // A stale filtered bookmark must show a real page, not "page 50 of 1".
  await call("Page.navigate",{url:origin+"/activity?actor=fixture-no-matching-actor&page=50"});
  await waitFor("/activity","#activity-results","en");
  assert.match(await evaluate('document.querySelector("#activity-results > p").innerText'),/Page 1 of 1.*0 matching entries/);
  assert.equal(await evaluate('document.querySelector("#activity-actor").value'),"fixture-no-matching-actor");
  console.log("ADMIN_ACTIVITY_PAGINATION_PASS");
  await navigate("/activity",'a[href^="/activity/detail?id="]',"en");
  await evaluate(`document.querySelector('a[href^="/activity/detail?id="]').click()`);
  await waitFor("/activity/detail","#activity-detail-content","en");
  assert.match(await evaluate('document.querySelector("h1").textContent'),/Activity detail #/);
  assert.ok(await evaluate(`!!document.querySelector('a[href*="raw=1"]')`));
  await assertLayout(390,"activity-detail","en");
  console.log("ADMIN_ACTIVITY_DETAIL_PASS");

  let layouts=0;
  for(const lang of ["en","es","pt"]){
    await navigate("/settings","#admin-language");
    await chooseLanguage(lang,"/settings");
    for(const width of [320,390,768,1280]){
      await call("Emulation.setDeviceMetricsOverride",{width,height:900,deviceScaleFactor:1,mobile:false});
      for(const page of ["/settings","/connections/chatgpt","/clients","/system","/targets","/maintenance","/activity/summary"]){
        await navigate(page,"main",lang);
        await assertLayout(width,page,lang);
        layouts++;
      }
    }
  }
  // Real HTMX 2.x request dispatch in the isolated browser fixture.
  await call("Page.navigate",{url:origin+"/activity?live=1"});
  await waitFor("/activity","#activity-results[data-activity-live]","pt");
  assert.equal(await evaluate('document.querySelector("#activity-results").getAttribute("hx-trigger")'),"every 10s");
  await evaluate(`window.fixturePollSends=0;
    document.addEventListener("htmx:beforeSend",e=>{if(e.detail.elt?.dataset.activityLive==="true")window.fixturePollSends++});
    Object.defineProperty(document,"hidden",{configurable:true,get:()=>true});
    const fixturePoll=()=>{const elt=document.querySelector("#activity-results");htmx.ajax("GET",elt.getAttribute("hx-get"),{source:elt,target:elt,select:"#activity-results",swap:"outerHTML show:none"}).catch(()=>{})};
    window.fixturePoll=fixturePoll;
    fixturePoll();`);
  await sleep(200);
  assert.equal(await evaluate("window.fixturePollSends"),0,"hidden Activity request must not be sent");
  await evaluate('Object.defineProperty(document,"hidden",{configurable:true,get:()=>false}); window.fixturePoll()');
  for(let attempt=0;attempt<40;attempt++){
    if(await evaluate("window.fixturePollSends===1"))break;
    if(attempt===39)throw new Error("visible Activity request was not sent");
    await sleep(50);
  }
  await evaluate('delete document.hidden');
  console.log("ADMIN_LIVE_VISIBILITY_PASS");
  // Expire only the disposable fixture's session, then use the actual
  // background request. Its last good table must remain visible.
  await sleep(350);
  await call("Network.clearBrowserCookies");
  await evaluate('window.fixturePoll()');
  for(let attempt=0;attempt<60;attempt++){
    if(await evaluate('document.querySelector("#activity-results")?.dataset.refreshPaused==="true" && !document.querySelector("#activity-refresh-warning").hidden'))break;
    if(attempt===59)throw new Error("expired Activity session was not surfaced");
    await sleep(50);
  }
  assert.equal(await evaluate('!!document.querySelector("#activity-results table")'),true);
  const sends=await evaluate("window.fixturePollSends");
  await evaluate('window.fixturePoll()');
  await sleep(200);
  assert.equal(await evaluate("window.fixturePollSends"),sends,"expired session must pause polling");
  console.log("ADMIN_LIVE_RECOVERY_PASS");
  assert.deepEqual(exceptions,[]);
  console.log(`ADMIN_BROWSER_PASS ${layouts} page/width/language combinations; setup, language persistence, write-only tunnel form.`);
} finally {
  browser.close();
}
