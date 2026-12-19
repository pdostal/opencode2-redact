import test from "node:test";
import assert from "node:assert/strict";
import {deflateSync,gunzipSync,gzipSync,inflateSync} from "node:zlib";
import {scanner,marker} from "../redact.js";
import {cleanBody,cleanSession} from "../payload.js";
import {guardEdit} from "../server.js";
const cases = [
 ["API_KEY=hunter2","API_KEY="+marker],
 ["log: DB_PASSWORD='a b'", "log: DB_PASSWORD='"+marker+"'"],
 ['{"clientSecret":"tiny"}','{"clientSecret":"[REDACTED]"}'],
 ["API_KEY=${MY_KEY}", "API_KEY=${MY_KEY}"],
 ["Authorization: Bearer abc.def","Authorization: Bearer "+marker],
 ["postgres://alice:hunter2@db/app","postgres://alice:[REDACTED]@db/app"],
 ["1: -----BEGIN CERTIFICATE-----\n2: YWJjZA==\n3: -----END CERTIFICATE-----\n4: fine","1: [REDACTED]\n4: fine"],
 ["-----BEGIN PRIVATE KEY-----\nYWJjZA==\nINFO next record","[REDACTED]\nINFO next record"],
 ["-----BEGIN PGP PUBLIC KEY BLOCK-----\nVersion: mock\n\nYWJjZA==\n-----END PGP PUBLIC KEY BLOCK-----",marker],
 ["-----BEGIN CERTIFICATE REQUEST-----\nYWJjZA==\n-----END CERTIFICATE REQUEST-----",marker],
 ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA comment",marker],
 ["0fddbc738b14e6784945cae03b3d01ab",marker],
 ["API_KEY=[REDACTED]","API_KEY=[REDACTED]"],
 ["/home/coder/external/ai-container/README.md", "/home/coder/external/ai-container/README.md"],
 ["### Basic " + "usage", "### Basic " + "usage"],
 ["/home/coder/external/ai-container/tests/hiddentest.py", "/home/coder/external/ai-container/tests/hiddentest.py"],
 ["Authorization: Basic " + "dXNlcjpwYXNz", "Authorization: Basic " + marker],
 ["Pub"+"keyAccepted"+"Algorithms", "Pub"+"keyAccepted"+"Algorithms"],
 ["token "+"="+"> binary(x)", "token "+"="+"> binary(x)"],
 ["id-token: "+"read", "id-token: "+"read"],
 ["permissions:\n  contents: "+"read"+"\n  id-token: "+"write",
  "permissions:\n  contents: "+"read"+"\n  id-token: "+"write"],
 ["id_token="+"s3cr3t", "id_token="+marker],
 ["token: "+"write", "token: "+"write"],
];
for (const [source,expected] of cases) test(source.slice(0,35),()=>assert.equal(scanner().text(source),expected));
test("generic classifier masks opaque tokens and keeps structured identifiers",()=>{
 const kept=[
  "Build20261212-01",
  "Build20261212123456-01",
  "123456789012345",
  "sle-micro-6.0.6.6-slem_basic@ec2_t3a.small",
  "sle-micro-6.0.0-1.20251218-slem_basic",
  "publiccloud_tools_0118.qcow2",
  "EC2-BYOS-Updates-VR",
  "publiccloud-testrepos-on-demand",
  "20261212123456Z",
  "20261212T123456Z",
  "some-word-like-this",
  "550e8400-e29b-41d4-a716-446655440000",
 ];
 for(const value of kept) assert.equal(scanner().text(value),value);
 const masked=[
  "f4ve3c74g37v42c",
  "Xk9mP2qR7sT",
  "aB3dE-fG7hI-jK9lM-nO2pQ",
  "2026121212345678",
  "1234-5678-9012-3456",
  "aBcDeFgHiJkL",
 ];
 for(const value of masked) assert.equal(scanner().text(value),marker);
});
test("base64 images survive",()=>{
 const b64=Buffer.from([0x89,0x50,0x4e,0x47, ...Array.from({length:300},(_,i)=>(i*37)%256)]).toString("base64");
 const url="data:image/png;base64,"+b64;
 assert.equal(scanner().text(b64),b64);
 assert.equal(scanner().text("![shot]("+url+")"),"![shot]("+url+")");
 const {raw}=cleanBody(JSON.stringify({messages:[{role:"tool",content:{output:{data:b64}}}]}));
 assert.ok(raw.includes(b64));
});
test("split text, tool arguments, and protocol identifiers",()=>{
 const id="call_3rK8z7JoP9hXS42gzYbQ0T78";
 const {raw}=cleanBody(JSON.stringify({messages:[{role:"user",content:[{type:"text",text:"API_"},{type:"text",text:"KEY=hunter2"}]},
 {role:"assistant",tool_calls:[{id,function:{name:"foo",arguments:'{"apiKey":"tiny"}'}}]}]}));
 assert.ok(!raw.includes("hunter2") && !raw.includes("tiny") && raw.includes(id));
});
test("guard allows unrelated changes and rejects marker writes",()=>{
 guardEdit({tool:"edit",input:{newString:"other line"}});
 for(const [tool,input] of [["write",{content:marker}],["edit",{newString:marker}],["apply_patch",{patchText:"+"+marker}]]){
   assert.throws(()=>guardEdit({tool,input}),/narrower/);
 }
});
test("refuse unknown wire formats",()=>assert.throws(()=>cleanBody('{"other":1}')));

import plugin from "../server.js";
import tui, { paintChunks, toastMessage } from "../tui.js";
function harness() {
  const hooks = {};
  const events = [];
  const ctx = {
    rpc:{register:async()=>({events:{emit:async(_,data)=>events.push(data)}})},
    session:{hook:async(name,fn)=>{hooks[name]=fn;}},
    tool:{hook:async(name,fn)=>{hooks[name]=fn;}}
  };
  return {hooks,events,ready:plugin.setup(ctx)};
}
test("wire hook masks residual secrets, leaves provider credentials intact",async()=>{
  const h=harness(); await h.ready;
  const request=new Request("http://localhost/v1/chat/completions", {method:"POST",headers:{
    authorization:"Bearer local-test", "content-type":"application/json"
  },body:JSON.stringify({messages:[{role:"user",content:"client_secret=tiny"}]})});
  const event={request,sessionID:"one"};
  await h.hooks["http.request"](event);
  assert.notEqual(event.request,request);
  assert.equal(event.request.headers.get("authorization"),"Bearer local-test");
  assert.equal((await event.request.json()).messages[0].content,"client_secret=[REDACTED]");
  assert.equal(h.events[0].count,1);
});
test("invalid or unsupported-encoding HTTP requests stop without leaking error context",async()=>{
  const h=harness(); await h.ready;
  for(const encoding of ["identity","zstd"]){
    const request=new Request("http://localhost",{method:"POST",headers:{
      "content-type":"application/json","content-encoding":encoding},body:'{"secret":"do-not-log"'});
    await assert.rejects(h.hooks["http.request"]({request}),{message:"Secret redaction failed; model request stopped."});
  }
});
test("gzip and deflate requests are decoded and re-encoded around scanning",async()=>{
  const h=harness(); await h.ready;
  for(const [encoding,pack,unpack] of [["gzip",gzipSync,gunzipSync],["deflate",deflateSync,inflateSync]]){
    const request=new Request("http://localhost",{method:"POST",headers:{
      "content-type":"application/json","content-encoding":encoding
    },body:pack(JSON.stringify({messages:[{role:"user",content:"API_KEY=tiny"}]}))});
    const event={request,sessionID:"one"};
    await h.hooks["http.request"](event);
    assert.equal(event.request.headers.get("content-encoding"),encoding);
    const body=JSON.parse(unpack(Buffer.from(await event.request.arrayBuffer())).toString());
    assert.equal(body.messages[0].content,"API_KEY=[REDACTED]");
  }
});
test("compressed requests without secrets pass through untouched",async()=>{
  const h=harness(); await h.ready;
  const request=new Request("http://localhost",{method:"POST",headers:{
    "content-type":"application/json","content-encoding":"gzip"
  },body:gzipSync(JSON.stringify({messages:[{role:"user",content:"hello"}]}))});
  const event={request,sessionID:"one"};
  await h.hooks["http.request"](event);
  assert.equal(event.request,request);
});
test("WebSocket response.create content and unknown frames",async()=>{
  const h=harness(); await h.ready;
  const event={sessionID:"one",frame:JSON.stringify({type:"response.create",input:"API_KEY=tiny"})};
  await h.hooks["experimental.ws.send"](event);
  assert.equal(JSON.parse(event.frame).input,"API_KEY=[REDACTED]");
  await assert.rejects(h.hooks["experimental.ws.send"]({frame:'{}'}),/request stopped/);
});
test("notifications carry external sources one toast each",async()=>{
 const h=harness(); await h.ready;
 const secret="api_"+"key=s3cr3t";
 const body=JSON.stringify({messages:[
  {role:"user",content:secret},
  {role:"assistant",content:"ok",reasoning_content:secret,
   tool_calls:[{id:"c1",function:{name:"shell",arguments:JSON.stringify({command:secret})}}]},
  {role:"tool",tool_call_id:"c1",content:secret},
 ]});
 const request=new Request("http://localhost/v1/chat/completions",{method:"POST",headers:{"content-type":"application/json"},body});
 const event={request,sessionID:"one"};
 await h.hooks["http.request"](event);
 assert.deepEqual(h.events.map(e=>e.source).sort(),["tool-input:shell","tool:shell","user"]);
 assert.ok(h.events.every(e=>e.count===1 && e.stage==="outgoing request"));
 assert.ok(!(await event.request.text()).includes("s3cr3t"));
});
test("reasoning is masked without a toast",async()=>{
 const h=harness(); await h.ready;
 const secret="api_"+"key=s3cr3t";
 const request=new Request("http://localhost",{method:"POST",headers:{"content-type":"application/json"},
   body:JSON.stringify({messages:[{role:"assistant",content:"",reasoning_content:secret}]})});
 const event={request,sessionID:"one"};
 await h.hooks["http.request"](event);
 assert.equal((await event.request.json()).messages[0].reasoning_content,"api_"+"key="+marker);
 assert.equal(h.events.length,0);
});
test("session hooks notify external sources only",async()=>{
 const h=harness(); await h.ready;
 const secret="api_"+"key=s3cr3t";
 const event={sessionID:"one",messages:[{role:"user",content:secret},{role:"assistant",content:"",reasoning_content:secret}]};
 await h.hooks["context"](event);
 assert.deepEqual(h.events.map(e=>e.source),["user"]);
});
test("OpenCode tool parts split input and output sources",()=>{
 const secret="api_"+"key=s3cr3t";
 const event={messages:[{role:"assistant",parts:[{type:"tool",name:"shell",
   state:{input:{command:secret},content:[{type:"text",text:secret}]}}]}]};
 assert.deepEqual(cleanSession(event).counts,{"tool-input:shell":1,"tool:shell":1});
});
test("shell commands the user runs with ! notify as shell",async()=>{
 const h=harness(); await h.ready;
 const secret="tok"+"en=s3cr3t";
 const event={sessionID:"one",messages:[{role:"user",metadata:{source:"shell"},
  content:[{type:"text",text:"The following shell command was executed by the user:\n<background-result kind=\"shell\" command=\""+secret+"\">\n"+secret}]}]};
 await h.hooks["context"](event);
 assert.deepEqual(h.events.map(e=>e.source),["shell"]);
 assert.equal(h.events[0].count,2);
 assert.ok(!event.messages[0].content[0].text.includes("s3cr3t"));
});
test("session notice is scoped and carries only a count",()=>{
  let callback,toast;
  tui.setup({client:{rpc:()=>({events:{on:(_,fn)=>{callback=fn;}}})},ui:{toast:{show:t=>{toast=t;}}}});
  callback({data:{sessionID:"one",count:2,stage:"context"}});
  assert.equal(toast.sessionID,"one");
  assert.match(toast.message,/Masked 2/);
});
test("shell notices name the shell source",()=>{
  let callback,toast;
  tui.setup({client:{rpc:()=>({events:{on:(_,fn)=>{callback=fn;}}})},ui:{toast:{show:t=>{toast=t;}}}});
  callback({data:{sessionID:"one",source:"shell",count:2,stage:"context"}});
  assert.match(toast.message,/in shell output/);
});
test("analyze matches masked output and returns ordered ranges and lines",()=>{
  for(const [source,expected] of cases){
    const scan=scanner();
    const result=scan.analyze(source);
    assert.equal(result.text,expected);
    assert.equal(result.text,scanner().text(source));
    for(const match of result.matches){
      assert.ok(match.start>=0 && match.end>match.start && match.end<=source.length);
      assert.ok(match.line>=1);
    }
    for(let i=1;i<result.matches.length;i++) assert.ok(result.matches[i].start>=result.matches[i-1].end);
  }
  const input="first\napi_key=s3cr3t\nlast";
  const result=scanner().analyze(input);
  assert.equal(result.matches[0].line,2);
  assert.equal(result.text,"first\napi_key="+marker+"\nlast");
});
test("armor blocks report one range covering the whole block",()=>{
  const key="-----BEGIN PRIVATE KEY-----\n"+"A".repeat(64)+"\n-----END PRIVATE KEY-----";
  const result=scanner().analyze(key);
  assert.equal(result.matches.length,1);
  assert.equal(result.matches[0].start,0);
  assert.equal(result.matches[0].end,key.length);
  assert.ok(result.text.includes(marker));
});
test("prompt hook stores redacted text and fixes mentions",async()=>{
  const h=harness(); await h.ready;
  const secret="api_"+"key=s3cr3t";
  const text="open @file then "+secret;
  const mention={start:text.indexOf("@file"),end:text.indexOf("@file")+5,text:"@file"};
  const event={sessionID:"one",messageID:"m1",prompt:{text,files:[{mention}]}};
  await h.hooks["prompt"](event);
  assert.equal(event.prompt.text,"open @file then api_"+"key="+marker);
  assert.equal(event.prompt.files[0].mention.start,mention.start);
  assert.equal(event.prompt.files[0].mention.end,mention.end);
  assert.equal(h.events.length,1);
  assert.equal(h.events[0].source,"user");
  assert.equal(h.events[0].count,1);
  assert.equal(h.events[0].stage,"prompt");
  assert.deepEqual(h.events[0].locations,["line 1"]);

  const after=secret+" then @file";
  const shifted={start:after.indexOf("@file"),end:after.indexOf("@file")+5,text:"@file"};
  const second={sessionID:"two",messageID:"m2",prompt:{text:after,agents:[{name:"x",mention:shifted}]}};
  await h.hooks["prompt"](second);
  assert.equal(second.prompt.agents[0].mention.start,second.prompt.text.indexOf("@file"));
  assert.equal(second.prompt.agents[0].mention.end,second.prompt.text.indexOf("@file")+5);

  const overlap={sessionID:"three",messageID:"m3",prompt:{text:secret,skills:[{id:"s",name:"x",mention:{start:0,end:secret.length,text:secret}}]}};
  await h.hooks["prompt"](overlap);
  assert.equal(overlap.prompt.skills[0].mention,undefined);
});
test("tool hook redacts stored content, metadata and errors with locations",async()=>{
  const h=harness(); await h.ready;
  const secret="api_"+"key=s3cr3t";
  const event={sessionID:"one",tool:"read",input:{path:"config.txt"},status:"completed",
    result:{content:[{type:"text",text:`1: ok\n2: ${secret}\n3: done`}],metadata:{note:secret}}};
  await h.hooks["execute.after"](event);
  assert.equal(event.result.content[0].text,`1: ok\n2: api_key=${marker}\n3: done`);
  assert.equal(event.result.metadata.note,"api_key="+marker);
  assert.equal(h.events.length,1);
  assert.equal(h.events[0].source,"tool:read");
  assert.equal(h.events[0].count,2);
  assert.deepEqual(h.events[0].locations,["config.txt:2"]);

  const failed={sessionID:"one",tool:"shell",input:{command:"test"},status:"error",
    error:{message:"failed "+secret,metadata:{password:"hunter2"}}};
  await h.hooks["execute.after"](failed);
  assert.equal(failed.error.message,"failed api_key="+marker);
  assert.equal(failed.error.metadata.password,marker);
});
test("toast includes redaction locations and chunk painting replaces markers",()=>{
  assert.match(toastMessage({source:"tool:read",count:2,locations:["src/app.js:3","src/app.js:8"]}),/src\/app\.js:3, src\/app\.js:8/);
  assert.equal(toastMessage({source:"user",count:1}).includes(" — "),false);
  const style={fg:{bright:true},attributes:5};
  const chunks=[{__isChunk:true,text:"before api_",fg:"red"},{__isChunk:true,text:"key=s3cr3t after",bg:"blue"}];
  const full=chunks.map(chunk=>chunk.text).join("");
  const matches=scanner().analyze(full).matches;
  assert.equal(matches.length,1);
  const out=paintChunks(chunks,matches,style);
  assert.equal(out.map(chunk=>chunk.text).join(""),"before api_key="+marker+" after");
  const marked=out.find(chunk=>chunk.text===marker);
  assert.equal(marked.fg,style.fg);
  assert.equal(marked.attributes&5,5);
  assert.equal(marked.bg,"blue");
});
test("keeps legitimate base64 identifiers, paths, git refs and version tokens",()=>{
  const b64 = s => Buffer.from(s).toString("base64");
  const prefixed = "PRRT_" + "kwDO" + "AQ0E" + "UM7" + "GJa8w";
  const repoNode = "R_" + "kgDO" + "JxYz" + "AbCd" + "EfGh";
  const prNode = "PR_" + "kwDO" + "AQ0E" + "UM8A" + "AAAB" + "YCpU" + "Eg";
  const kept = [
    b64("010:Repository17630288"),
    b64("012:Organization6918706"),
    prefixed,
    repoNode,
    prNode,
    "/home/coder/.cache/tmp/opencode/ses_" + "9f8e" + "7d6c" + "5b4a" + "3210" + ".log",
    "/tmp/AbCdEf123456.json",
    "a837" + "b59",
    "a837" + "b5921fa",
    "a837" + "b5921fab",
    "0123456789abcdef".repeat(2) + "01234567",
    "0123456789abcdef".repeat(4),
    "opensuse" + "15" + "sp4",
    "sle" + "micro" + "6" + "sp1",
    "release" + "2026" + "build" + "7",
    "abc" + "123" + "def" + "456",
    "foo1" + "bar2" + "baz3",
    "clientSecret",
    "sessionSecret",
    "20261212T123456Z",
    b64("hello world"),
    b64("a normal sentence"),
  ];
  for (const value of kept) assert.equal(scanner().text(value),value);
});
test("masks encoded secrets and still catches strict tokens",()=>{
  const b64 = s => Buffer.from(s).toString("base64");
  const secret = ["api","key"].join("_") + "=" + "s3" + "cr3t";
  const bad = [
    b64("user" + ":" + "pass"),
    b64("admin" + ":" + "super" + "secret"),
    b64(secret),
    Buffer.from(Array.from({length:24},(_,i)=>(i*97+41)&255)).toString("base64"),
    Buffer.from([0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89]).toString("base64"),
    "0123456789abcdef".repeat(2),
    "prrt_" + "kwDO" + "AQ0E" + "UM7" + "GJa8w",
    "Xk9m" + "P2qR" + "7sT",
    "aBcDe" + "FgHi" + "JkL",
    b64("Xk9m" + "P2qR" + "7sT"),
  ];
  for (const value of bad) assert.equal(scanner().text(value),marker);
  const key = ["API","KEY"].join("_") + "=";
  assert.equal(scanner().text(key + "0123456789abcdef".repeat(2) + "01234567"), key + marker);
  assert.equal(scanner().text(key + "0123456789abcdef".repeat(4)), key + marker);
});
test("decoded base64 secret counts once and reports location",()=>{
  const secret = ["api","key"].join("_") + "=" + "s3" + "cr3t";
  const value = Buffer.from(secret).toString("base64");
  const scan = scanner();
  const result = scan.analyze("line one\n" + value + "\nlast");
  assert.equal(result.text,"line one\n" + marker + "\nlast");
  assert.equal(result.matches.length,1);
  assert.equal(result.matches[0].line,2);
  assert.equal(scan.count,1);
});
test("keeps camelCase code identifiers",()=>{
  const kept = [
    "set" + "Use" + "Wrap" + "Mode",
    "get" + "Element" + "By" + "Id",
    "get" + "Style" + "Sheet",
    "query" + "Selector" + "All",
    "dispatch" + "Event",
    "add" + "Event" + "Listener",
    "XML" + "Http" + "Request",
    "editor.session." + "set" + "Use" + "Wrap" + "Mode" + "(true);",
  ];
  for (const value of kept) assert.equal(scanner().text(value),value);
  const bad = ["aBcDe" + "FgHi" + "JkL", "Xk9m" + "P2qR" + "7sT"];
  for (const value of bad) assert.equal(scanner().text(value),marker);
});
test("keeps digit-bearing camelCase identifiers",()=>{
  const kept = [
    "utf" + "8" + "Encode",
    "base" + "64" + "Encode",
    "base" + "64" + "Decode",
    "encode" + "UTF" + "8" + "String",
    "read" + "UInt" + "32" + "BE",
    "is" + "Base" + "64" + "Data",
    "const decoded = utf" + "8" + "Encode(input);",
  ];
  for (const value of kept) assert.equal(scanner().text(value),value);
  const bad = [
    "f4" + "ve3" + "c74" + "g37" + "v42" + "c",
    "chinese" + "12" + "r" + "3" + "t" + "4" + "secret",
    "Xk9m" + "P2qR" + "7sT",
  ];
  for (const value of bad) assert.equal(scanner().text(value),marker);
});
test("keeps identifiers with git ref suffixes",()=>{
  const kept = ["graphify-" + "4e8b91c3", "my-plugin-" + "deadbeef", "abc-" + "12345678", "x-" + "de2d7a2"];
  for (const value of kept) assert.equal(scanner().text(value),value);
  const bad = ["Xk9m-" + "P2qR" + "-7sT", "f4" + "ve3" + "c74" + "g37" + "v42" + "c"];
  for (const value of bad) assert.equal(scanner().text(value),marker);
});
test("keeps ISO timestamps and URL paths",()=>{
  const b64 = Buffer.from(Array.from({length:24},(_,i)=>(i*97+41)&255)).toString("base64");
  const kept = [
    "[REDACTED]:41:07Z",
    "[REDACTED]:41:07.123+02:00",
    "[REDACTED]:41:07-05:00",
    "https://github.com/pdostal/opencode2-[REDACTED]",
    "https://api.github.com/repos/os-[REDACTED]",
    "github.com/pdostal/opencode2-[REDACTED]",
  ];
  for (const value of kept) assert.equal(scanner().text(value),value);
  for (const value of [b64, "https://example.com/?q=" + b64, "https://example.com/#q=" + b64, '{"data":"' + b64 + '"}']) {
    assert.ok(scanner().text(value).includes(marker));
  }
});
