import assert from 'node:assert/strict';
import { readFile, mkdir } from 'node:fs/promises';
import { gunzipSync } from 'node:zlib';
import { resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
const { chromium } = await import(process.argv[2] ? pathToFileURL(resolve(process.argv[2])).href : 'playwright-core');
const root = resolve('work/stock/www');
const origin = 'http://flint.test';
const js = await readFile('work/view.js', 'utf8');
const css = await readFile('work/view.css');
const object = /const object = '([^']+)'/.exec(js)[1];
const types = {js:'application/javascript',css:'text/css',html:'text/html',woff2:'font/woff2',ttf:'font/ttf',woff:'font/woff',svg:'image/svg+xml',json:'application/json',png:'image/png'};
await mkdir('work/ui', {recursive:true});
const browser = await chromium.launch({executablePath:process.argv[3],headless:true,args:['--disable-background-networking']});
try {
    for (const [locale,theme,width] of [['ru','default',1280],['en','dark',390],['ru','default',360]]) {
        const page = await browser.newPage({ viewport:{width,height:1000}, locale, deviceScaleFactor:1, serviceWorkers:'block' });
        page.setDefaultTimeout(4500);
        const errors = [];
        page.on('pageerror', e => errors.push(e.message));
        const mac = '02:00:00:00:00:02';
        let config = { enabled:false, autostart:false, allLAN:false, devices:[], revision:0 };
        let protocol = 'awg', iface = 'wgclient1';
        let fail = false;
        const calls = [];
        await page.route('**/*',async route=>{
            const request = route.request(), url = new URL(request.url());
            if (url.origin !== origin) return route.abort();
            if (url.pathname === '/rpc') {
                const {id,params} = request.postDataJSON();
                const [,obj,action,args] = Array.isArray(params) ? params : [];
                let result = {};
                if (obj === 'ui' && action === 'get_lang') result = {lang:locale};
                if (obj === 'clients') result = {clients:[{mac,alias:'Studio PC'},{mac:'02:00:00:00:00:03',alias:'Guest'}]};
                if (obj === object) {
                    calls.push(action);
                    if (action === 'apply') {
                        assert.equal(args.revision,config.revision);
                        assert.deepEqual(Object.keys(args).sort(), ['allLAN','autostart','devices','enabled','revision']);
                        config = {...args, revision:config.revision+1};
                    }
                    result = {config, clients:[{mac,ip:'192.168.9.2'}], iface, protocol,
                        state:config.enabled?(protocol?'active':'waiting'):'off', reason:protocol?'':'multiple', count:config.enabled&&protocol?1:0,
                        counters:{flows:0,candidates:0,discoveries:0,marked:0,sent:0,answers:0,other:0}};
                    if (fail) result = {error:'unavailable'};
                }
                return route.fulfill({ json:{jsonrpc:'2.0', id, result} });
            }
            const file = url.pathname === '/' ? '/gl_home.html' : url.pathname;
            const path = resolve(root,'.'+file);
            if (!path.startsWith(root+sep)) return route.abort();
            const contentType = types[file.split('.').at(-1)];
            if (!contentType) return route.fulfill({status:404});
            let body;
            if (file === '/views/glinet-discord-voice.css') body = css;
            else try { body = await readFile(path); } catch {
                try { body = gunzipSync(await readFile(path+'.gz')); } catch { return route.fulfill({status:404}); }
            }
            return route.fulfill({body,contentType});
        });
        try {
            await page.goto(origin);
            await page.waitForFunction(()=>!!document.querySelector('#app')?.__vue__);
            await page.addStyleTag({url:'/theme/'+theme+'/index.css'});
            const version = await page.evaluate(({source,locale,theme})=>{
                const app = document.querySelector('#app').__vue__;
                const Vue = app.$options._base;
                app.$i18n.locale = locale;
                const view = (0,eval)(source);
                app.$el.style.display='none';
                const mount = document.createElement('main');
                document.body.append(mount);
                document.body.style.background='var(--background-body)';
                window.suite=new Vue({parent:app,render:h=>h('main',{attrs:{id:'fixture'}},[h(view,{ref:'page'})])}).$mount(mount);
                return Vue.version;
            },{source:js,locale,theme});
            const view = page.locator('.dv-page');
            await view.getByText('Studio PC',{exact:true}).waitFor();
            const summary = view.locator('dl.dv-summary');
            await summary.getByText('AmneziaWG',{exact:true}).waitFor();
            await summary.getByText('wgclient1',{exact:true}).waitFor();
            assert.equal(await view.getByText('WireGuard',{exact:true}).count(),0);
            assert.equal(await view.getByText('Guest',{exact:true}).count(),0);
            await view.getByText('Studio PC',{exact:true}).click();
            const toggles = view.getByRole('switch');
            assert.equal(await toggles.count(),2);
            await toggles.nth(1).press('Space');
            await view.getByText(locale==='ru'?'Применить':'Apply',{exact:true}).click();
            await page.waitForFunction(()=>window.suite.$refs.page.status.config.revision===1);
            assert.deepEqual(config.devices,[mac]);
            assert.ok(config.autostart && !config.enabled);
            await toggles.first().click();
            await page.waitForFunction(()=>window.suite.$refs.page.status.config.revision===2);
            assert.ok(config.enabled);
            await page.evaluate(()=>document.fonts.ready.then(()=>undefined));
            await page.waitForTimeout(300);
            await view.screenshot({path:'work/ui/'+locale+'-'+width+'.png'});
            const geometry = await view.evaluate(el=>({width:el.getBoundingClientRect().width,scroll:el.scrollWidth,
                cards:window.suite.$refs.page.$children.map(c=>c.$options._componentTag).filter(t=>t==='gl-card').length,
                buttons:el.querySelectorAll('button').length}));
            assert.ok(geometry.width+1 >= geometry.scroll, JSON.stringify(geometry));
            assert.equal(geometry.cards,3);
            assert.equal(geometry.buttons,3);
            const refresh = () => page.evaluate(()=>window.suite.$refs.page.refresh());
            protocol='wg'; iface='wgclient2';
            await refresh();
            await summary.getByText('WireGuard',{exact:true}).waitFor();
            await summary.getByText('wgclient2',{exact:true}).waitFor();
            assert.equal(await view.getByText('AmneziaWG',{exact:true}).count(),0);
            assert.equal(await page.evaluate(()=>window.suite.$refs.page.dirty),false);
            protocol=''; iface='';
            await refresh();
            await view.getByText(locale==='ru'?'Ожидание':'Waiting',{exact:true}).waitFor();
            assert.equal(await summary.getByText('—',{exact:true}).count(),2);
            protocol='awg'; iface='wgclient1';
            await refresh();
            await summary.getByText('AmneziaWG',{exact:true}).waitFor();
            await toggles.first().press('Enter');
            await page.waitForFunction(()=>window.suite.$refs.page.status.config.revision===3);
            assert.ok(!config.enabled && config.autostart);
            await view.getByText(locale==='ru'?'Вся основная LAN':'Entire main LAN',{exact:true}).click();
            await view.getByText(locale==='ru'?'Применить':'Apply',{exact:true}).click();
            await page.waitForFunction(()=>window.suite.$refs.page.status.config.revision===4);
            assert.ok(config.allLAN && !config.devices.length);
            fail=true;
            await page.evaluate(()=>window.suite.$refs.page.refresh());
            await view.getByRole('alert').waitFor();
            fail=false;
            await page.evaluate(()=>window.suite.$refs.page.refresh(true));
            await view.getByRole('alert').waitFor({state:'hidden'});
            await page.evaluate(()=>window.suite.$destroy());
            assert.equal(await page.locator('link[href*="glinet-discord-voice"]').count(),0);
            assert.deepEqual(errors,[]);
            assert.equal(calls.filter(x=>x==='apply').length,4);
            console.log('PASS OUI',version,locale,theme,geometry);
        } catch(e) {
            console.error(errors, calls, (await page.locator('body').innerText()).slice(-800));
            await page.screenshot({path:'work/ui/failure.png'});
            throw e;
        } finally {await page.close();}
    }
} finally { await browser.close(); }
