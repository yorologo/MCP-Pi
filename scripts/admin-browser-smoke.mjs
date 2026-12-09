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
  throw new Error(`Admin page did not become ready: ${path} / ${selector} / ${language || ""}`);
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
