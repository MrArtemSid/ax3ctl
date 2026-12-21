'use strict';
const assert = require('node:assert/strict');
const { test } = require('node:test');
const fs = require('node:fs');
const read = file => fs.readFileSync(`${__dirname}/root/${file}`, 'utf8');
// Model only the DOM operations used by this view. Forbid HTML string children.
const document = { createTextNode: value => ({ textContent: String(value) }) };
function E(tag, attrs, children = []) {
	const events = {};
	const node = {
		tag, children: [], disabled: false,
		addEventListener(type, fn) { events[type] = fn; },
		// Deliberately invoke even disabled controls to exercise handler guards.
		fire(type = 'click') { return events[type]({ target: this }); },
		get textContent() { return this.children.map(c => c.textContent).join(''); },
		set textContent(value) { this.replaceChildren(document.createTextNode(value)); },
		replaceChildren(...nodes) {
			assert(nodes.every(c => c && typeof c === 'object' && 'textContent' in c));
			this.children = nodes;
		}
	};
	for (const [k, v] of Object.entries(attrs || {})) {
		if (typeof v === 'function') node.addEventListener(k, v);
		else node[k] = v;
	}
	node.replaceChildren(...children);
	return node;
}
function all(node, tag) {
	return [...(node.tag === tag ? [node] : []), ...(node.children || []).flatMap(c => all(c, tag))];
}
const acl = JSON.parse(read('usr/share/rpcd/acl.d/luci-app-ax3ctl-editor.json'))['luci-app-ax3ctl-editor'];
const src = read('www/luci-static/resources/view/ax3ctl-editor.js');
const profile = {dns:{servers:[{type:'https',tag:'doh'},{type:'fallback',tag:'dns-remote',servers:['doh']}]},providers:[{tag:'sub',url:'@keep'}],route:{rule_set:[]}};
const rev='a'.repeat(64), rev2='b'.repeat(64);
const doc=(text=JSON.stringify(profile), revision=rev)=>({ok:true,text,revision});
async function mount(replies, write=true, protocol='https:') {
    const calls=[];
    const rpc={declare({object,method,params}) {
        assert.equal(object,'luci.ax3ctl');
        assert.deepEqual(params,method==='editor_read'?['target']:['target','revision','text']);
        return async (...args)=>{calls.push([method,...args]);return replies.shift()};
    }};
    const win={confirm:()=>true,location:{protocol}};
    const view=new Function('view','rpc','L','E','document','window',src)({extend:v=>v},rpc,{hasViewPermission:()=>write},E,document,win);
    const root=await view.render(await view.load());
    return {root,calls,win,editor:all(root,'textarea')[0],btn:name=>all(root,'button').find(b=>b.textContent===name)};
}
test('standalone profile does not suggest a missing WARP detour',async()=>{
    const h=await mount([{...doc(),warp_configured:false}]);
    const preset=h.btn('DoQ → DoH');
    assert(preset.hidden && preset.disabled);
    await preset.fire();
    assert.equal(h.editor.value,doc().text);
});
test('configuration tab uses only the editor ACL',()=>{
    assert.deepEqual(acl.read.ubus['luci.ax3ctl'],['editor_read']);
    assert.deepEqual(acl.write.ubus['luci.ax3ctl'],['editor_check','editor_apply']);
    const menu=JSON.parse(read('usr/share/luci/menu.d/luci-app-ax3ctl-editor.json'));
    assert.deepEqual(menu['admin/services/ax3ctl/editor'], {
        title:'Конфигурация',order:20,action:{type:'view',path:'ax3ctl-editor'},depends:{acl:['luci-app-ax3ctl-editor']}
    });
});
test('HTTP opens the masked editor immediately and allows changes with normal readback', async()=>{
    const replies=[doc(),{ok:true,changed:true,revision:rev},{ok:true,changed:true,revision:rev2}];
    const h=await mount(replies,true,'http:');
    assert.deepEqual(h.calls,[['editor_read','singbox']]);
    assert.equal(h.btn('Продолжить по HTTP'),undefined);
    assert.match(h.root.textContent,/HTTP не защищает/);
    const box=h.editor;
    assert.equal(box.value,doc().text); assert.equal(box.readOnly,false);
    await h.btn('DoQ → DoH').fire(); replies.push(doc(box.value,rev2));
    await h.btn('Проверить').fire(); await h.btn('Применить').fire();
    assert.deepEqual(h.calls.map(c=>c[0]),['editor_read','editor_check','editor_apply','editor_read']);
    assert.match(h.root.textContent,/Применено/);
});
for (const [source, initial] of [
    ['provider', profile],
    ['SRS', {...profile,providers:[],route:{rule_set:[{tag:'list',url:'@keep'}]}}]
]) {
    test(`HTTP drops duplicate ${source} URL before check and apply, then reads back`,async()=>{
        const replies=[doc(JSON.stringify(initial)),{ok:true,changed:true,revision:rev},{ok:true,revision:rev2}];
        const h=await mount(replies,true,'http:');
        await h.btn('DoQ → DoH').fire();
        const box=all(h.root,'textarea')[0];
        const masked=JSON.stringify(JSON.parse(box.value));
        replies.push(doc(masked,rev2));
        const raw=box.value.replace('"url": "@keep"','"url": "https://example.org/private",\n      "url": "@keep"');
        assert.match(raw,/https:\/\//);
        box.value=raw; await box.fire('input');
        await h.btn('Проверить').fire();
        assert.equal(box.value,raw); assert(!h.btn('Применить').disabled);
        // Even a whitespace-only change without an input event must fail the handler guard.
        box.value+=' '; await h.btn('Применить').fire(); assert.equal(h.calls.length,2);
        box.value=raw; await h.btn('Применить').fire();
        assert.deepEqual(h.calls,[['editor_read','singbox'],['editor_check','singbox',rev,masked],
            ['editor_apply','singbox',rev,masked],['editor_read','singbox']]);
        assert.equal(box.value,masked); assert.match(h.root.textContent,/Применено/);
    });
}
test('HTTP refuses new subscription and SRS URLs before RPC, even for manual edits',async()=>{
    const h=await mount([doc()],true,'http:');
    const box=all(h.root,'textarea')[0];
    for (const name of ['+ Подписка','+ Список SRS']) assert(h.btn(name).disabled);
    for (const change of [ {providers:[{url:'https://example.org/new'}]}, {route:{rule_set:[{url:'https://example.org/list'}]}} ]) {
        box.value=JSON.stringify({...profile,...change});await box.fire('input');
        await h.btn('Проверить').fire();await h.btn('Применить').fire();
        assert.equal(h.calls.length,1);assert.match(h.root.textContent,/HTTPS/);
    }
});
test('HTTPS permits new sources; HTTP read-only stays read-only',async()=>{
    const h=await mount([doc(),{ok:true,changed:true,revision:rev}]);
    await h.btn('+ Подписка').fire(); h.editor.value=h.editor.value.replace('https://','https://example.org/sub');
    await h.btn('Проверить').fire();assert.equal(h.calls[1][0],'editor_check');
    const ro=await mount([doc()],false,'http:');
    assert(all(ro.root,'textarea')[0].readOnly);await ro.btn('Проверить').fire();assert.equal(ro.calls.length,1);
});
test('draft DoQ keeps fallback and subscriptions; checked before apply, reread',async()=>{
    const replies=[doc(),{ok:true,changed:true,revision:rev},{ok:true,changed:true,revision:rev2}];
    const h=await mount(replies); await h.btn('DoQ → DoH').fire(); await h.btn('DoQ → DoH').fire();
    const obj=JSON.parse(h.editor.value); assert.deepEqual(obj.providers,profile.providers);
    assert.deepEqual(obj.dns.servers.find(s=>s.tag==='dns-remote').servers,['doq-warp-v4','doh']);
    assert.equal(obj.dns.servers.filter(s=>s.type==='quic').length,1);
    assert.equal(obj.dns.servers.find(s=>s.type==='quic').server_port,853);
    assert.equal(h.calls.length,1); assert(h.btn('Применить').disabled);
    replies.push(doc(h.editor.value,rev2)); await h.btn('Проверить').fire();await h.btn('Применить').fire();
    assert.deepEqual(h.calls.map(x=>x[0]),['editor_read','editor_check','editor_apply','editor_read']);
    assert.equal(h.calls[2][2],rev);assert(h.btn('Применить').disabled);
});
test('no edit without rights, disallow stale save or unchecked changes',async()=>{
    const ro=await mount([doc()],false); await ro.btn('DoQ → DoH').fire();await ro.btn('Проверить').fire(); assert.equal(ro.calls.length,1);assert(ro.editor.readOnly);
    const h=await mount([doc(),{ok:true,changed:true,revision:rev},{ok:false,error:'stale'}]);
    await h.btn('DoQ → DoH').fire(); await h.btn('Проверить').fire(); h.editor.value+=' ';await h.editor.fire('input');await h.btn('Применить').fire();assert.equal(h.calls.length,2);
    await h.btn('Проверить').fire();assert.match(h.root.textContent,/изменён/);assert(h.btn('Применить').disabled);
});
test('UCI change needs explicit confirmation',async()=>{
    const h=await mount([doc(),doc("config ax3ctl 'main'\n option enabled '1'"),{ok:true,changed:true,revision:rev}]);
    await h.btn('AX3CTL · UCI').fire();h.editor.value=h.editor.value.replace("'1'","'0'");await h.editor.fire('input');await h.btn('Проверить').fire();h.win.confirm=()=>false; await h.btn('Применить').fire();assert.equal(h.calls.length,3);assert.equal(h.calls[2][1],'ax3ctl');
});
