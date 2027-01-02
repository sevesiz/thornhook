"""DOM-based cross-site scripting: the JavaScript parser and the flows found with it."""

from __future__ import annotations

import time
from typing import Any

import pytest

from test_scripts import DATABASE, PLUGIN_ID, _load, _passive

js_syntax = _load("js_syntax")
sf = _load("scripts_flows")
sa = _load("scripts_analysis")

# A script, and the worst flow in it: kind, severity and confidence, or nothing.
CASES = [
    ('el.innerHTML=decodeURIComponent(location.hash.slice(1))', 'markup high firm'),
    ('el.innerHTML=location.hash.slice(1)', 'markup low tentative'),
    ("var q=new URLSearchParams(location.search).get('q');document.getElementById('x').innerHTML='<b>'+q+'</b>'", 'markup high firm'),
    ("const {search}=window.location;const p=new URLSearchParams(search);const n=p.get('n');document.write(`<h1>${n}</h1>`)", 'markup high firm'),
    ('eval(location.hash.substr(1))', 'script high firm'),
    ('setTimeout(\'go("\'+location.search+\'")\',10)', 'script high firm'),
    ('setTimeout(function(){el.innerHTML=unescape(location.hash)},10)', 'markup high firm'),
    ("location.href=new URL(location.href).searchParams.get('next')", 'address medium firm'),
    ("location=decodeURIComponent(location.search.split('next=')[1])", 'address medium firm'),
    ("location.href=location.pathname+'?a='+location.search", ''),
    ("const url=new URL(location.href);url.searchParams.set('v',value);location.replace(url.href)", ''),
    ("const url=new URL(location.href);url.searchParams.set('v',value);location.replace(url.toString())", ''),
    ("const url=new URL(location.href);location.href=url.pathname+url.search", ''),
    ("const url=new URL(new URLSearchParams(location.search).get('u'));location.replace(url.href)", 'address medium firm'),
    ("location.href=location.href.split('#')[0]", ''),
    ("location.href=location.href.replace('http:','https:')", ''),
    ("window.location.replace('/login?next='+encodeURIComponent(location.href))", ''),
    ('el.textContent=decodeURIComponent(location.hash)', ''),
    ('el.innerHTML=DOMPurify.sanitize(decodeURIComponent(location.hash))', ''),
    ('el.innerHTML=encodeURIComponent(location.hash)', ''),
    ("var n=parseInt(location.hash.slice(1));el.innerHTML='p'+n", ''),
    ("function esc(s){return s.replace(/&/g,'&amp;').replace(/</g,'&lt;')}el.innerHTML=esc(decodeURIComponent(location.hash))", ''),
    ("window.addEventListener('message',function(e){el.innerHTML=e.data.html})", 'markup high firm'),
    ("window.addEventListener('message',e=>{if(e.origin!=='https://a.b')return;el.innerHTML=e.data.html})", 'markup high tentative'),
    ("addEventListener('message',({data})=>{eval(data)})", 'script high firm'),
    ('onmessage=e=>{const m=JSON.parse(e.data);show(m.t)};function show(t){box.innerHTML=t}', 'markup high firm'),
    ('worker.onmessage=e=>{el.innerHTML=e.data}', ''),
    ("function getP(n){var r=new RegExp('[?&]'+n+'=([^&]*)').exec(location.search);return r&&decodeURIComponent(r[1])}el.innerHTML=getP('a')", 'markup high firm'),
    ("function getUrlVars(){var vars={};window.location.href.replace(/[?&]+([^=&]+)=([^&]*)/gi,function(m,k,v){vars[k]=v});return vars}$('#x').html(decodeURI(getUrlVars()['n']))", 'markup high firm'),
    ("function g(){var o={};location.search.substring(1).split('&').forEach(function(p){var a=p.split('=');o[a[0]]=decodeURIComponent(a[1])});return o}var o=g();$('#a').append('<i>'+o.name+'</i>')", 'markup high firm'),
    ("var vars={},h,hs=window.location.href.slice(window.location.href.indexOf('?')+1).split('&');for(var i=0;i<hs.length;i++){h=hs[i].split('=');vars[h[0]]=unescape(h[1])}el.outerHTML=vars.x", 'markup high firm'),
    ('$(location.hash)', 'selector low tentative'),
    ("$('<div>'+unescape(location.hash)+'</div>').appendTo('body')", 'markup high firm'),
    ("$('#a').append($('<b>').text(unescape(location.hash)))", ''),
    ("$('#a').text(unescape(location.hash))", ''),
    ("new FormData().append('a',unescape(location.hash))", ''),
    ("class A{constructor(){this.q=new URLSearchParams(location.search).get('q')}render(){this.el.innerHTML=this.q}}new A().render()", 'markup high firm'),
    ('function A(){this.q=window.name}A.prototype.r=function(){document.body.innerHTML=this.q};new A().r()', 'markup high firm'),
    ("var x='';b.onclick=function(){el.innerHTML=x};x=window.name", 'markup high firm'),
    ("var h=window.name;h='safe';el.innerHTML=h", ''),
    ('(function(w,d){var l=w.location,q=l.search;d.write(unescape(q))})(window,document)', 'markup high firm'),
    ("(function($){$('#a').html(unescape(location.search))})(jQuery)", 'markup high firm'),
    ("localStorage.setItem('a',unescape(location.hash));el.innerHTML=localStorage.getItem('a')", 'markup high firm'),
    ("var s=document.createElement('script');s.src=new URLSearchParams(location.search).get('u');document.head.appendChild(s)", 'address high firm'),
    ("var s=document.createElement('script');s.src='/js/'+location.hash;", ''),
    ('var i=new Image;i.src=window.name', ''),
    ("var a=unescape(location.hash.slice(1));if(a==='home'){el.innerHTML=a}", 'markup high tentative'),
    ('var a=unescape(location.hash.slice(1));if(/^[a-z]+$/.test(a))el.innerHTML=a', 'markup high tentative'),
    ('el.innerHTML=n(12).parse(location.search).q', 'markup high tentative'),
    ("React.createElement('div',{dangerouslySetInnerHTML:{__html:unescape(location.hash)}})", 'markup high firm'),
    ('function f(location){el.innerHTML=unescape(location.search)}', ''),
    ('el.innerHTML=document.referrer', 'markup low tentative'),
    ("async function f(){const p=await Promise.resolve(window.name);el.insertAdjacentHTML('beforeend',p)}", 'markup high firm'),
    ('for(const [k,v] of new URLSearchParams(location.search)){el.innerHTML+=v}', 'markup high firm'),
    ('var p=Object.fromEntries(new URLSearchParams(location.search).entries());el.innerHTML=p.x', 'markup high firm'),
    ("el.setAttribute('onclick','go('+location.hash+')')", 'script high firm'),
    ("a.setAttribute('href',new URLSearchParams(location.search).get('u'))", 'address low firm'),
    ("var a=1;switch(location.hash){case '#a':el.innerHTML='x'}", ''),
    ('el.innerHTML=location.hash.length', ''),
    ('fetch(location.href).then(r=>r.text()).then(t=>{el.innerHTML=t})', ''),
    ('var u=location.search;var o={a:{b:u}};var {a:{b:c}}=o;el.innerHTML=unescape(c)', 'markup high firm'),
    ("var parts=['<p>',window.name,'</p>'];el.innerHTML=parts.join('')", 'markup high firm'),
    ("var out=[];out.push(window.name);el.innerHTML=out.join('')", 'markup high firm'),
    ('const run=cb=>cb(window.name);run(v=>{el.innerHTML=v})', 'markup high firm'),
    ("window.open(new URLSearchParams(location.search).get('u')||'/')", 'address medium firm'),
    ('var x={};x.y={};x.y.z=window.name;document.write(x.y.z)', 'markup high firm'),
    ('e.exports=function(){el.innerHTML=window.name}', 'markup high firm'),
    ('function a(x){return b(x)}function b(x){return a(x)}el.innerHTML=a(window.name)', ''),
    ('el.innerHTML=location', 'markup low tentative'),
]


@pytest.mark.parametrize("script, expected", CASES)
def test_flows(script: str, expected: str) -> None:
    found = sf.find_flows([script])
    worst = found["flows"][0] if found["flows"] else None
    assert (f"{worst['kind']} {worst['severity']} {worst['confidence']}" if worst else "") == expected
    assert found["complete"]


@pytest.mark.parametrize("script", [
    "a = b / c / d; e = /[/]\\/x/gi.test(f) ? g : /h/;",
    "for (var i = 0, n = ('a' in b) ? 1 : 2; i < n; i++) ; for (const k in o) x(k); for await (let [a, b] of c()) d(a)",
    "x = a ? b : c ? (d, e) : f => g; y = (a, {b, c = 1}, ...d) => ({ b })",
    "`a${b + `c${{ d: 1 }.d}`}e\\`$`; tag`x${1}`",
    "class A extends B { static #p = 1; static { this.x = 1 } get y() { return this.#p } async *z() { yield* q(); yield } 'w' = 2; [k]() {} }",
    "async () => { await x; for (;;) break; await (async function () {})() }; async(1); var async = 2",
    "import d, { a as b, 'x y' as c } from 'm'; import 'n'; export { b as default, c as 'z' }; export * as q from 'r'; export default class {}",
    "label: while (1) { continue label }\nlet a = 1\nlet\nb = 2\na\n++b\nif (a) b\nelse c\ndo x(); while (0) y()",
    "var o = { get a() { return 1 }, set a(v) {}, get: 1, set, async b() {}, async: 2, *c() {}, 'd-e': 3, [f]: 4, ...g, if: 5 }; o.class.new?.[0]?.(1) ?? 2",
    "switch (a) { case 1: case 2: b(); break; default: c() } try { x() } catch { y() } finally { z() }",
    "new a.b.C; new (d())(1); new.target; x = 1_000n + .5e-3 + 0xFF; delete a[b], void 0; a ||= b; c **= 2",
    "#!/usr/bin/env node\n<!-- old\nvar \\u0061b = 'c\\\nd'; /* e */",
])
def test_the_parser_reads(script: str) -> None:
    assert js_syntax.parse(script)


@pytest.mark.parametrize("script", ["var = 1", "a b c (", "`${", "{", "x = {a b}", "'open", "/* open", "a ? b", "(1", "import {", "export {"])
def test_the_parser_refuses(script: str) -> None:
    with pytest.raises(js_syntax.SyntaxProblem):
        js_syntax.parse(script)


def test_scripts_of_a_page_share_their_variables() -> None:
    result = sa.analyze_text(['{"json": "location"}', "var q = decodeURIComponent(location.hash);", "broken (", "el.innerHTML = q;"], DATABASE)
    flow, = result["dom"]["flows"]
    assert "location.hash" in flow["from"]["snippet"] and "innerHTML = q" in flow["to"]["snippet"] and "line" not in flow["to"]
    assert result["dom"]["flows_complete"]
    flow, = sa.analyze_text(["el.innerHTML = window.name"], DATABASE)["dom"]["flows"]
    assert "line" not in flow["to"]  # it would not be the line of the page


def test_secrets_are_hidden_in_the_way() -> None:
    key = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
    flow, = sa.analyze_text(f"var k='{key}';\nel.innerHTML='{key}'+window.name", DATABASE)["dom"]["flows"]
    assert flow["to"]["line"] == 2 and key not in str(flow)


@pytest.mark.parametrize("script", [
    "(" * 50_000 + "location",
    "[" * 50_000 + "location",
    "var a=location.hash;" + "{" * 50_000,
    "var a=window.name;el.innerHTML=" + "+".join(["a"] * 100_000),
    "var a=window.name;a" + ".slice(1)" * 100_000 + ";el.innerHTML=a",
    "var a=window.name;" + "".join(f"function f{i}(x){{f{(i * 7 + 1) % 3000}(x+a);f{(i * 5 + 2) % 3000}(a+x);el.innerHTML=x}}" for i in range(3000)) + "f0(a)",
    "var o={};var a=window.name;" + "o=[o,o,a,o];" * 50_000 + "el.innerHTML=o",
    "el.innerHTML=location.hash;" * 50_000,
    "location;el.innerHTML;'" + "\\a" * 500_000,
    "location;el.innerHTML;`" + "$" * 500_000,
    "location;el.innerHTML;/" + "[a" * 500_000,
])
def test_hostile_scripts_take_a_limited_time(script: str) -> None:
    started = time.thread_time()
    sf.find_flows([script], 2.0)
    assert time.thread_time() - started < 5


def test_flows_become_issues_and_are_kept(host) -> None:
    host.enable(PLUGIN_ID)
    script = "var q = new URLSearchParams(location.search).get('q');\ndocument.getElementById('r').innerHTML = q;\nlocation = new URLSearchParams(location.search).get('next');"
    snapshot = {"url": "https://app.test/a.js?v=1", "scheme": "https", "host": "app.test", "port": 443, "path": "/a.js?v=1",
                "response_headers": [["Content-Type", "text/javascript"]], "response_body": script}
    xss, redirect = _passive(host)(snapshot)
    assert xss.title == "DOM-based XSS: location.search reaches innerHTML assignment"
    assert (xss.severity, xss.confidence) == ("high", "firm") and "line 2" in xss.detail
    assert redirect.title == "DOM-based open redirect or XSS: location.search reaches location assignment"
    again = _passive(host)({**snapshot, "url": "https://app.test/a.js?v=2"})
    assert [i.fingerprint for i in again] == [xss.fingerprint, redirect.fingerprint]

    import asyncio

    async def invoke(name: str, **event: Any) -> Any:
        return await host.registry.invoke_action(f"{PLUGIN_ID}.{name}", {"location": "plugin", **event})

    assert asyncio.run(invoke("scripts-hosts"))["hosts"][0]["flows"] == 4  # two addresses, two flows each
    flows = asyncio.run(invoke("scripts-host", host="app.test"))["flows"]
    assert flows[0]["url"] == "https://app.test/a.js?v=1" and flows[0]["to"]["line"] == 2
