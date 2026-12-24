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
        const profiles = JSON.parse(await readFile('service/profiles.json', 'utf8')).map(p=>p.name);
        const engineProfiles = ['auto',...Object.keys(JSON.parse(await readFile('service/engine.json','utf8')))];
        let invalidProfile = null;
        let current = {};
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
                        assert.deepEqual(Object.keys(args).sort(), ['allLAN','autostart','devices','enabled','mode','profile','revision']);
                        assert.ok(['vpn','direct','zapret'].includes(args.mode));
                        assert.ok(args.mode==='zapret' ? engineProfiles.includes(args.profile) :
                            args.profile==='auto' || profiles.includes(args.profile));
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
                    if (config.mode === 'direct' || config.mode === 'zapret') {
                        Object.assign(result, {iface:'eth1', protocol:'direct', reason:'', state:config.enabled?'active':'off', count:config.enabled?count:0});
                        if (config.enabled && current.profile) Object.assign(result.counters,{flows:1,candidates:5,discoveries:1,fakes:6,sent:3,answers:2});
                        if (config.enabled) Object.assign(result.counters,current);
                    }
                    if (invalidProfile !== null) result.config = {...config, profile:invalidProfile};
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
            const modes = view.getByRole('radiogroup',{name:locale==='ru'?'Режим':'Mode'}).getByRole('radio');
            const vpn = modes.first(), direct = modes.last();
            const processing = view.getByRole('radiogroup',{name:locale==='ru'?'Обработка':'Processing'});
            const voice = processing.getByRole('radio',{name:locale==='ru'?'Только голос':'Voice only'});
            const engine = processing.getByRole('radio',{name:'Discord (zapret2)'});
            const engineProfile = view.getByLabel(locale==='ru'?'Профиль zapret2':'zapret2 profile');
            const profile = view.getByLabel(locale==='ru'?'Голосовой профиль':'Voice profile');
            const result = view.locator('.dv-profile-result');
            const stages = view.locator('.dv-stages');
            const auto = locale==='ru'?'Автоподбор (с general.bat)':'Auto (start with general.bat)';
            assert.equal(await profile.count(),0);
            assert.equal(await processing.count(),0);
            const scope = view.getByRole('radiogroup',{name:locale==='ru'?'Устройства':'Devices'}).getByRole('radio');
            const picked = scope.first(), all = scope.last();
            // A status from an earlier version did not include a mode.
            assert.ok(await vpn.isChecked() && !await direct.isChecked());
            assert.equal(await page.evaluate(()=>window.suite.$refs.page.dirty),false);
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
            assert.ok(config.autostart && !config.enabled && config.mode==='vpn' && config.profile==='auto');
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
            await vpn.press('ArrowRight');
            assert.ok(await focused(direct) && await direct.isChecked());
            await view.getByText(/После смены режима|Rejoin the voice/).waitFor();
            await profile.press('Enter');
            const options = page.locator('.el-select-dropdown__item:visible');
            await options.first().waitFor();
            assert.equal(profiles[0],'GENERAL');
            assert.ok(!profiles.includes('ALT11'));
            assert.deepEqual(await options.allTextContents(), [auto,'general.bat',...profiles.slice(1)]);
            await page.keyboard.press('ArrowDown');
            await page.keyboard.press('ArrowDown');
            await page.keyboard.press('Enter');
            await page.waitForFunction(()=>window.suite.$refs.page.form.profile==='GENERAL');
            await view.getByText(/general\.bat.*ALT11/).waitFor();
            const retry = view.getByRole('button',{name:locale==='ru'?'Повторить':'Retry'});
            for (const reason of ['path','incident']) {
                fault = reason;
                await refresh();
                await retry.waitFor();
                await view.getByText(/Черновик останется|leaves the draft/).waitFor();
                assert.match(await view.locator('.dv-saved').innerText(),/1$/);
                if (reason === 'path') {
                    await view.locator('.gl-toggle-wrapper .show-transition').first().waitFor({state:'detached'});
                    await view.screenshot({path:'work/ui/retry-'+locale+'-'+width+'.png'});
                }
                await retry.click();
                await retry.waitFor({state:'hidden'});
                assert.equal(config.revision,2);
                assert.deepEqual(config.devices,[mac]);
                assert.ok(!config.allLAN && await all.isChecked() && config.mode==='vpn' && await direct.isChecked());
                assert.equal(await profile.inputValue(),'general.bat');
                assert.equal(config.profile,'auto');
                await summary.getByText('AmneziaWG',{exact:true}).waitFor();
                assert.ok(await page.evaluate(()=>window.suite.$refs.page.dirty));
            }
            fault = 'timeout';
            await refresh();
            await view.getByText(/Не хватило времени|Route checks timed out/).waitFor();
            assert.equal(await retry.count(),0);
            fault = '';
            await toggles.first().press('Enter');
            await page.waitForFunction(()=>window.suite.$refs.page.status.config.revision===3);
            assert.ok(!config.enabled && config.autostart && !config.allLAN && config.mode==='vpn' && await vpn.isChecked());
            await all.click();
            await view.getByText(/При включении|Enabling Discord Voice/).waitFor();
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
            const apply = view.getByRole('button',{name:locale==='ru'?'Применить':'Apply'});
            clients = full.slice(0,2);
            await refresh();
            await direct.click();
            assert.ok(await apply.isEnabled() && config.mode==='vpn');
            await view.getByRole('button',{name:locale==='ru'?'Отменить':'Cancel'}).click();
            assert.ok(await vpn.isChecked() && await apply.isDisabled());
            // Enabling with a direct draft works even if no VPN is detected.
            protocol=''; iface='';
            await direct.click();
            await view.getByText(/Провайдер|ISP/).waitFor();
            assert.equal(await profile.inputValue(),auto);
            await view.getByText(/general\.bat.*ALT11.*(следующий профиль|next profile)/).waitFor();
            await toggles.first().click();
            await page.waitForFunction(()=>window.suite.$refs.page.status.config.revision===6);
            assert.ok(config.enabled && config.mode==='direct' && config.allLAN);
            await summary.getByText('eth1',{exact:true}).waitFor();
            await summary.getByText(locale==='ru'?'Напрямую':'Direct',{exact:true}).waitFor();
            assert.equal(await result.count(),0);
            current = {profile:'GENERAL'};
            await refresh();
            assert.match(await result.innerText(),/^general\.bat.*(пока не получен|No Discovery)/);
            current = {profile:'ALT',confirmed:true};
            await refresh();
            assert.match(await result.innerText(),/ALT .*(Звук проверьте|Check audio)/);
            assert.ok(config.profile==='auto' && await apply.isDisabled());
            const packets = view.locator('dl.dv-values:not(.dv-summary)');
            await packets.getByText(/Доп\. пакеты|Extra packets/).waitFor();
            assert.deepEqual(await packets.locator('dd').allTextContents(),['5','1','6','3','2']);
            assert.doesNotMatch(await packets.innerText(),/VPN|Вне WAN|Outside WAN/);
            assert.ok(await view.evaluate(el=>el.clientWidth+1>=el.scrollWidth));
            await view.locator('.gl-toggle-wrapper .show-transition').first().waitFor({state:'detached'});
            await view.screenshot({path:'work/ui/direct-'+locale+'-'+width+'.png'});
            const manual = profiles.at(-1);
            await profile.click();
            await options.getByText(manual,{exact:true}).click();
            assert.equal(await profile.inputValue(),manual);
            await refresh();
            assert.ok(config.profile==='auto' && await apply.isEnabled());
            assert.equal(await view.getByText(/следующий профиль|next profile/).count(),0);
            assert.match(await result.innerText(), /^ALT /);
            current = {profile:manual,confirmed:false};
            await apply.click();
            await page.waitForFunction(()=>window.suite.$refs.page.status.config.revision===7);
            assert.equal(config.profile,manual);
            assert.ok((await result.innerText()).startsWith(manual));
            assert.ok(await profile.evaluate(el=>el.clientWidth+1>=el.scrollWidth));
            for (const [reason, match] of [['queue',/NFQUEUE/],['wan',/IPv4/],['direct',/дополнительные пакеты|extra packets/],['path',/WAN/],['route',/WAN/]]) {
                fault = reason;
                await refresh();
                const message = await view.getByRole('alert').innerText();
                assert.match(message, match);
                assert.doesNotMatch(message, /VPN/);
            }
            fault=''; protocol='awg'; iface='wgclient1';
            await vpn.click();
            await refresh();
            assert.ok(config.mode==='direct' && await vpn.isChecked());
            await summary.getByText('eth1',{exact:true}).waitFor();
            await page.waitForTimeout(250); // Same stock gl-button debounce as above.
            await apply.click();
            await page.waitForFunction(()=>window.suite.$refs.page.status.config.revision===8);
            assert.ok(config.enabled && config.mode==='vpn' && config.profile===manual);
            await summary.getByText('AmneziaWG',{exact:true}).waitFor();
            await packets.getByText(/Отмечено|Marked/).waitFor();
            assert.doesNotMatch(await packets.innerText(),/WAN/);
            assert.equal(await result.count(),0);
            assert.equal(await profile.count(),0);
            await direct.click();
            assert.equal(await profile.inputValue(),manual);
            assert.ok(await voice.isChecked());
            await voice.press('ArrowRight');
            assert.ok(await focused(engine) && await engine.isChecked() && await direct.isChecked());
            await view.getByText(/HTTPS.*QUIC.*STUN/).waitFor();
            assert.equal(await profile.count(),0);
            assert.equal(await engineProfile.inputValue(),auto);
            await view.getByText(/WAN.*(повторной попытке|Discord retries).*EXP/).waitFor();
            await engineProfile.press('Enter');
            await options.first().waitFor();
            assert.equal(engineProfiles[1],'GENERAL');
            assert.deepEqual(await options.allTextContents(),[auto,'general.bat',...engineProfiles.slice(2)]);
            await page.keyboard.press('ArrowDown');
            await page.keyboard.press('ArrowDown');
            await page.keyboard.press('Enter');
            await page.waitForFunction(()=>window.suite.$refs.page.form.profile==='GENERAL');
            if (engineProfiles.includes('EXP')) {
                await engineProfile.click();
                await options.getByText('EXP',{exact:true}).click();
                await view.getByText(/EXP.*(вручную|manual).*Discord/).waitFor();
                assert.equal(await engineProfile.inputValue(),'EXP');
            }
            const longest = engineProfiles.reduce((a,b) => a.length > b.length ? a : b);
            const longLabel = longest === 'GENERAL' ? 'general.bat' : longest;
            await engineProfile.click();
            await options.getByText(longLabel,{exact:true}).click();
            assert.equal(await engineProfile.inputValue(),longLabel);
            assert.ok(await engineProfile.evaluate(el=>el.clientWidth+1>=el.scrollWidth));
            await engineProfile.click();
            await options.getByText('ALT11',{exact:true}).click();
            await voice.click();
            assert.equal(await profile.inputValue(),manual);
            await engine.click();
            assert.equal(await engineProfile.inputValue(),'ALT11');
            assert.equal(await view.getByText(/следующий профиль|next profile/).count(),0);
            // Until Apply, even the live diagnostics still describe the saved VPN.
            await refresh();
            await summary.getByText('AmneziaWG',{exact:true}).waitFor();
            assert.ok(config.mode==='vpn' && config.profile===manual);
            current = {profile:'ALT11',confirmed:false,engine:{TLS:'GENERAL'}};
            await apply.click();
            await page.waitForFunction(()=>window.suite.$refs.page.status.config.revision===9);
            assert.ok(config.enabled && config.allLAN && config.mode==='zapret' && config.profile==='ALT11');
            await summary.getByText('Discord (zapret2)',{exact:true}).waitFor();
            await summary.getByText('eth1',{exact:true}).waitFor();
            assert.match(await result.innerText(), /^ALT11.*(пока не получен|No Discovery)/);
            assert.equal(await stages.count(),0);
            assert.deepEqual(await packets.locator('dd').allTextContents(),['5','1','3','2']);
            assert.doesNotMatch(await packets.innerText(),/Доп\. пакеты|Extra packets|Отмечено|Marked|VPN/);
            await direct.click();
            assert.ok(await engine.isChecked() && await apply.isDisabled());
            current.confirmed=true;
            await refresh();
            assert.match(await result.innerText(),/^ALT11.*(Звук проверьте|Check audio)/);
            assert.ok(await view.evaluate(el=>el.clientWidth+1>=el.scrollWidth));
            await view.locator('.gl-toggle-wrapper .show-transition').first().waitFor({state:'detached'});
            await view.screenshot({path:'work/ui/zapret-'+locale+'-'+width+'.png'});
            fault='engine';
            await refresh();
            assert.match(await view.getByRole('alert').innerText(),/zapret2/);
            fault='';
            for (const bad of ['AUTO','ALT15']) {
                invalidProfile=bad;
                await refresh();
                await view.getByRole('alert').waitFor();
                assert.ok(await engineProfile.isDisabled() && await apply.isDisabled());
                invalidProfile=null;
                await page.evaluate(()=>window.suite.$refs.page.refresh(true));
                await view.getByRole('alert').waitFor({state:'hidden'});
            }
            await engineProfile.click();
            await options.getByText('general.bat',{exact:true}).click();
            assert.ok(await apply.isEnabled() && config.profile==='ALT11');
            assert.match(await result.innerText(),/^ALT11/);
            current = {profile:'GENERAL',confirmed:true};
            await apply.click();
            await page.waitForFunction(()=>window.suite.$refs.page.status.config.revision===10);
            assert.ok(config.mode==='zapret' && config.profile==='GENERAL');
            assert.match(await result.innerText(),/^general\.bat/);
            await voice.click();
            assert.equal(await profile.inputValue(),auto);
            await view.getByRole('button',{name:locale==='ru'?'Отменить':'Cancel'}).click();
            assert.ok(await engine.isChecked() && await apply.isDisabled());
            await engineProfile.click();
            await options.getByText(auto,{exact:true}).click();
            assert.equal(await stages.count(),0);
            // A TLS attempt alone does not establish that voice Discovery was attempted.
            current = {engine:{TLS:'ALT11', Unknown:'GENERAL', Media:'auto', QUIC:'EXP'}};
            await page.waitForTimeout(250);
            await apply.click();
            await page.waitForFunction(()=>window.suite.$refs.page.status.config.revision===11);
            assert.ok(config.mode==='zapret' && config.profile==='auto');
            assert.deepEqual(await stages.locator('dt').allTextContents(),['TLS']);
            assert.deepEqual(await stages.locator('dd').allTextContents(),['ALT11']);
            assert.equal(await result.count(),0);
            current = {profile:'GENERAL', confirmed:false, engine:{
                Discovery:'GENERAL', Media:'ALT11', TLS:longest, HTTP:'GENERAL', QUIC:'ALT11', Download:longest,
            }};
            await refresh();
            assert.deepEqual(await stages.locator('dt').allTextContents(),['Discovery','Media','TLS','HTTP','QUIC','Download']);
            assert.deepEqual(await stages.locator('dd').allTextContents(),['general.bat','ALT11',longLabel,'general.bat','ALT11',longLabel]);
            assert.match(await result.innerText(),/пока не получен|No Discovery/);
            current.confirmed=true;
            await refresh();
            assert.match(await result.innerText(),/Звук проверьте|Check audio/);
            assert.ok(await stages.evaluate(el=>el.clientWidth+1>=el.scrollWidth));
            assert.ok(await view.evaluate(el=>el.clientWidth+1>=el.scrollWidth));
            await view.screenshot({path:'work/ui/auto-'+locale+'-'+width+'.png'});
            await vpn.click();
            assert.equal(await stages.count(),1);
            await page.waitForTimeout(250);
            await apply.click();
            await page.waitForFunction(()=>window.suite.$refs.page.status.config.revision===12);
            assert.ok(config.enabled && config.mode==='vpn' && config.profile==='auto');
            assert.equal(await stages.count(),0);
            assert.equal(await processing.count(),0);
            await page.evaluate(()=>window.suite.$destroy());
            assert.equal(await page.locator('link[href*="glinet-discord-voice"]').count(),0);
            assert.deepEqual(errors,[]);
            assert.equal(calls.filter(x=>x==='apply').length,12);
            assert.equal(calls.filter(x=>x==='retry').length,2);
            console.log('PASS OUI',version,locale,theme,geometry);
        } catch(e) {
            console.error(errors, calls, (await page.locator('body').innerText()).slice(-800));
            await page.screenshot({path:'work/ui/failure.png'});
            throw e;
        } finally {await page.close();}
    }
} finally { await browser.close(); }
