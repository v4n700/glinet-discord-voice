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
        let fail = false, fault = '', alias = 'Studio PC', clients = [{mac,ip:'192.168.9.2'}];
        const calls = [];
        await page.route('**/*',async route=>{
            const request = route.request(), url = new URL(request.url());
            if (url.origin !== origin) return route.abort();
            if (url.pathname === '/rpc') {
                const {id,params} = request.postDataJSON();
                const [,obj,action,args] = Array.isArray(params) ? params : [];
                let result = {};
                if (obj === 'ui' && action === 'get_lang') result = {lang:locale};
                if (obj === 'clients') result = {clients:[{mac,alias},{mac:'02:00:00:00:00:03',alias:'Guest'}]};
                if (obj === object) {
                    calls.push(action);
                    if (action !== 'get_status') {
                        const headers = await request.allHeaders();
                        assert.ok(headers.origin === origin || headers['sec-fetch-site'] === 'same-origin');
                        if (headers.origin) assert.equal(headers.origin, origin);
                        if (headers['sec-fetch-site']) assert.equal(headers['sec-fetch-site'], 'same-origin');
                    }
                    if (action === 'apply') {
                        assert.equal(args.revision,config.revision);
                        assert.deepEqual(Object.keys(args).sort(), ['allLAN','autostart','devices','enabled','revision']);
                        config = {...args, revision:config.revision+1};
                        if (fault === 'storage') fault = '';
                    } else if (action === 'retry') {
                        assert.deepEqual(args, {revision:config.revision});
                        assert.ok(fault === 'path' || fault === 'incident');
                        fault = '';
                    }
                    const count = clients.filter(c => config.allLAN || config.devices.includes(c.mac)).length;
                    result = {config, clients, iface, protocol,
                        state:config.enabled?(protocol?'active':'waiting'):'off', reason:protocol?'':'multiple', count:config.enabled&&protocol?count:0,
                        counters:{flows:0,candidates:0,discoveries:0,marked:0,sent:0,answers:0,other:0}};
                    if (fault) Object.assign(result, {state:'error', reason:fault, count:0});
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
            const toggles = view.getByRole('switch');
            assert.equal(await toggles.count(),2);
            const picked = view.getByRole('radio').first(), all = view.getByRole('radio').last();
            const pc = view.getByRole('checkbox', {name:/Studio PC/});
            const focused = locator => locator.evaluate(el => el === document.activeElement);
            await toggles.nth(1).press('Tab');
            assert.ok(await focused(picked));
            await page.keyboard.press('ArrowRight');
            assert.ok(await focused(all) && await all.isChecked());
            await view.getByText(/128/).waitFor();
            await page.keyboard.press('ArrowLeft');
            await page.keyboard.press('Tab');
            assert.ok(await focused(pc));
            await page.keyboard.press('Space');
            assert.ok(await pc.isChecked());
            await pc.press('Enter');
            assert.ok(!await pc.isChecked());
            await view.getByText('Studio PC',{exact:true}).click();
            await toggles.nth(1).press('Space');
            await view.getByText(locale==='ru'?'Применить':'Apply',{exact:true}).click();
            await page.waitForFunction(()=>window.suite.$refs.page.status.config.revision===1);
            assert.deepEqual(config.devices,[mac]);
            assert.ok(config.autostart && !config.enabled);
            await toggles.first().click();
            await page.waitForFunction(()=>window.suite.$refs.page.status.config.revision===2);
            assert.ok(config.enabled);
            await view.getByText(/Ждём подключения|Waiting for a voice/).waitFor();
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
            alias = 'StudioPC'.repeat(10);
            clients = Array.from({length:35}, (_,i) => ({
                mac:'02:00:00:00:00:'+(i+2).toString(16).padStart(2,'0'), ip:'192.168.9.'+(i+2),
            }));
            clients.push({mac,ip:'192.168.9.42'});
            await refresh();
            await page.evaluate(()=>window.suite.$refs.page.loadNames());
            await view.getByText(alias,{exact:true}).waitFor();
            await view.getByRole('checkbox',{name:/192\.168\.9\.2, 192\.168\.9\.42/}).waitFor();
            assert.equal(await view.getByRole('checkbox').count(),35);
            assert.equal(await summary.locator('dd').nth(2).innerText(),'2');
            const overflow = await view.locator('.dv-devices, .dv-device, .dv-device > *')
                .evaluateAll(nodes => nodes.filter(el => el.scrollWidth > el.clientWidth+1).map(el=>el.className));
            assert.deepEqual(overflow,[]);
            await view.screenshot({path:'work/ui/long-'+locale+'-'+width+'.png'});
            const full = Array.from({length:129}, (_,i) => ({
                mac:'02:00:00:00:00:'+(i+2).toString(16).padStart(2,'0'), ip:'192.168.9.'+(i+2),
            }));
            clients = full;
            await refresh();
            await page.evaluate(macs => { window.suite.$refs.page.form.devices = macs; }, full.slice(0,128).map(c=>c.mac));
            const last = view.getByRole('checkbox').last();
            assert.ok(await last.isDisabled());
            await view.getByRole('checkbox').nth(1).press('Space');
            assert.ok(await last.isEnabled());
            await view.getByRole('button',{name:locale==='ru'?'Отменить':'Cancel'}).click();
            assert.ok(!await page.evaluate(()=>window.suite.$refs.page.dirty));
            await all.click();
            assert.ok(!config.allLAN && await all.isChecked());
            const retry = view.getByRole('button',{name:locale==='ru'?'Повторить':'Retry'});
            for (const reason of ['path','incident']) {
                fault = reason;
                await refresh();
                await retry.waitFor();
                await view.getByText(/Черновик останется|leaves the draft/).waitFor();
                assert.match(await view.locator('.dv-saved').innerText(),/1$/);
                if (reason === 'path') {
                    await view.locator('.gl-toggle-wrapper .show-transition').waitFor({state:'detached'});
                    await view.screenshot({path:'work/ui/retry-'+locale+'-'+width+'.png'});
                }
                await retry.click();
                await retry.waitFor({state:'hidden'});
                assert.equal(config.revision,2);
                assert.deepEqual(config.devices,[mac]);
                assert.ok(!config.allLAN && await all.isChecked());
                assert.ok(await page.evaluate(()=>window.suite.$refs.page.dirty));
            }
            fault = 'timeout';
            await refresh();
            await view.getByText(/Не хватило времени|Route checks timed out/).waitFor();
            assert.equal(await retry.count(),0);
            fault = '';
            await toggles.first().press('Enter');
            await page.waitForFunction(()=>window.suite.$refs.page.status.config.revision===3);
            assert.ok(!config.enabled && config.autostart && !config.allLAN);
            await all.click();
            await view.getByText(/При включении|Turning on voice routing/).waitFor();
            await view.getByText(locale==='ru'?'Применить':'Apply',{exact:true}).click();
            await page.waitForFunction(()=>window.suite.$refs.page.status.config.revision===4);
            assert.ok(config.allLAN && !config.devices.length);
            fault='storage';
            await refresh();
            await view.getByRole('alert').waitFor();
            // Stock gl-button ignores another click on the same instance for 200 ms.
            await page.waitForTimeout(250);
            await view.getByText(locale==='ru'?'Применить':'Apply',{exact:true}).click();
            await page.waitForFunction(()=>window.suite.$refs.page.status.config.revision===5);
            assert.ok(!config.enabled && config.allLAN);
            fail=true;
            await page.evaluate(()=>window.suite.$refs.page.refresh());
            await view.getByRole('alert').waitFor();
            fail=false;
            await page.evaluate(()=>window.suite.$refs.page.refresh(true));
            await view.getByRole('alert').waitFor({state:'hidden'});
            await page.evaluate(()=>window.suite.$destroy());
            assert.equal(await page.locator('link[href*="glinet-discord-voice"]').count(),0);
            assert.deepEqual(errors,[]);
            assert.equal(calls.filter(x=>x==='apply').length,5);
            assert.equal(calls.filter(x=>x==='retry').length,2);
            console.log('PASS OUI',version,locale,theme,geometry);
        } catch(e) {
            console.error(errors, calls, (await page.locator('body').innerText()).slice(-800));
            await page.screenshot({path:'work/ui/failure.png'});
            throw e;
        } finally {await page.close();}
    }
} finally { await browser.close(); }
