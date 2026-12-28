// Run with Node and playwright-core. See tests/luci/README.md.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright-core');
const mount = require('./fixtures.cjs');
const root = path.resolve(__dirname, '../../luci-app-asclash');
const read = (file) => fs.readFileSync(path.join(root, file), 'utf8');
const view = (file) => read('rootfs/www/luci-static/resources/view/asclash/' + file);
const version = read('Makefile').match(/^PKG_VERSION:=(\S+)/m)[1];
const utils = view('utils.js').replace(
    /^const ASCLASH_VERSION = .*;/m,
    "const ASCLASH_VERSION = '" + version + "';"
);
const ru = Object.fromEntries(
    [...read('po/ru/asclash.po').matchAll(/^msgid (".*")\r?\nmsgstr (".*")/gm)].map((m) => [
        JSON.parse(m[1]),
        JSON.parse(m[2])
    ])
);
const widths = [320, 360, 768, 1024, 1280];

async function layout(page, width) {
    await page.setViewportSize({ width, height: 820 });
    await page.evaluate((side) => {
        const main = document.querySelector('main');
        main.style.marginLeft = side ? '220px' : '';
        main.style.width = side ? 'calc(100% - 245px)' : '';
        window.scrollTo(0, 0);
    }, width === 1024);
    await page.evaluate(
        () => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(() => done())))
    );
    const overflow = await page.evaluate(() =>
        [
            document.documentElement,
            ...document.querySelectorAll('main section,main .btn,main summary,main .asclash-metric')
        ]
            .filter((el) => el.clientWidth && el.scrollWidth > el.clientWidth + 3)
            .map((el) => el.id || (el.tagName === 'BUTTON' ? el.className + ' ' + el.textContent.slice(0,50) + ' ' + el.clientWidth : el.className || el.nodeName))
    );
    assert.deepEqual(overflow, [], 'Horizontal overflow at ' + width + ': ' + overflow.join(', '));
}

async function status(page) {
    await layout(page, 1280);
    assert.equal(await page.locator('.asc-runtime').evaluate(el => getComputedStyle(el).display), 'grid');
    await page.locator('.asc-open-panel').click();
    assert(await page.evaluate(() => window.panelOpened));
    assert.equal(await page.locator('.asc-summary .asc-runtime-row').count(), 4);
    assert.equal(await page.locator('.asclash-installed .asc-runtime-row').count(), 2);
    const disclosure = page.locator('.asclash-source summary');
    const headerHeight = () => page.locator('.asclash-kernel > div:first-child').evaluate(el => el.offsetHeight);
    const firstRowTop = selector => page.locator(selector + ' .asc-runtime-row').first()
        .evaluate(el => el.getBoundingClientRect().top);
    assert.equal(await firstRowTop('.asc-summary'), await firstRowTop('.asclash-installed'));
    const closedHeight = await headerHeight();
    await disclosure.click();
    assert.equal(await headerHeight(), closedHeight, 'Opening the source must not shift the kernel rows');
    assert(await page.locator('.asclash-source .asc-reinstall').isVisible());
    await page.locator('.asclash-source .asc-reinstall:enabled').waitFor();
    if (process.env.LUCI_KERNEL_PREVIEW)
        await page.screenshot({ path: process.env.LUCI_KERNEL_PREVIEW, fullPage: true });
    await disclosure.click();
    assert(await page.locator('.asc-reinstall').isHidden());
    for (const version of ['v1.19.34', 'v1.19.35']) {
        await page.evaluate(value => { window.installedVersion = value; }, version);
        await page.locator('.asclash-kernel-actions button').click();
        if (version === 'v1.19.34') await page.locator('.asc-kernel-download button').waitFor();
        else await page.locator('.asclash-source .asc-reinstall').waitFor({ state: 'attached' });
        assert.equal(await headerHeight(), closedHeight);
    }
    await layout(page, 360);
    assert.equal(await page.locator('.asc-runtime').evaluate(el => getComputedStyle(el).display), 'block');
    const metrics = page.locator('button.asclash-metric');
    assert.equal(await metrics.count(), 3);
    for (const width of widths) {
        await layout(page, width);
        assert(await metrics.evaluateAll(nodes => nodes.every(node => {
            const number = node.querySelector('span');
            return number.offsetHeight <= parseFloat(getComputedStyle(number).lineHeight) + 2;
        })), 'Counters must stay on one line');
        for (const m of await metrics.all()) {
            assert.equal(await m.getAttribute('aria-expanded'), 'false');
            const direction = () => m.evaluate(el => Math.sign(new DOMMatrix(getComputedStyle(el, '::after').transform).b));
            assert.equal(await direction(), -1);
            await m.locator('strong').click();
            assert.equal(await direction(), 1);
            assert.equal(await m.getAttribute('aria-expanded'), 'true');
            await m.locator('span').click();
            assert.equal(await m.getAttribute('aria-expanded'), 'false');
            await m.click({ position: { x: (await m.boundingBox()).width * 0.7, y: 12 } });
            assert.equal(await m.getAttribute('aria-expanded'), 'true');
            assert(
                await m.evaluate((el) =>
                    el
                        .getAttribute('aria-controls')
                        .split(' ')
                        .every((id) => document.getElementById(id))
                )
            );
        }
        assert.equal(await page.locator('.asclash-grouped-mobile').isVisible(), width <= 640);
        assert.equal(await page.locator('.asclash-grouped-table').isVisible(), width > 640);
        assert.equal(await page.locator('.asclash-grouped-condition').count(), 3);
        await layout(page, width);
        for (const key of ['Enter', 'Space', 'Enter'])
            await page.locator('.asclash-metric[aria-expanded=true]').first().press(key);
        assert.equal(
            await page.locator('.asclash-table-wrap:visible,.asclash-grouped-mobile:visible').count(),
            0
        );
    }
    await page.locator('.asclash-smart-node[data-leading=true]').first().waitFor();
    await layout(page, 360);
    const api = page.locator('.asc-api-result');
    const reachable = await api.textContent();
    assert.match(reachable, /API reachable|Доступен/);
    assert.match(await page.locator('.asc-source-mode').textContent(), /Local configuration|Локальная конфигурация/);
    const menu = page.locator('.asc-service-menu');
    await menu.click();
    await page.locator('.asclash-source summary').click();
    const source = page.locator('.asclash-source select');
    await source.selectOption('prizrak');
    assert(await page.locator('.asclash-source .asc-reinstall').isDisabled());
    await source.selectOption('official');
    await layout(page, 360);
    page.once('dialog', dialog => dialog.accept());
    const service = page.locator('.asclash-service-actions button:last-child');
    for (const action of ['start', 'stop']) {
        await service.click();
        await page.locator('.asclash-service-actions [data-action=' + action + ']').waitFor();
        assert.equal(await api.textContent() === reachable, action === 'stop');
    }
    await page.evaluate(() => { window.candidate = true; window.render(); });
    const candidate = page.locator('.ace_editor');
    await candidate.waitFor();
    await layout(page, 320);
    await candidate.evaluate(el => ace.edit(el).insert('# check\n'));
    assert.equal(await page.locator('textarea.cbi-input-text').inputValue(), '# check\nmode: rule\n');
    await candidate.evaluate(el => ace.edit(el).undo());
    assert.equal(await page.locator('textarea.cbi-input-text').inputValue(), 'mode: rule\n');
}

async function fullscreen(page, area, edit) {
    await area.evaluate((el) => {
        window.original = el;
        el.scrollTop = el.scrollHeight;
    });
    await page.locator('.asc-expand').first().click();
    const dialog = page.locator('dialog.asc-screen[open]');
    await dialog.waitFor();
    assert(
        await dialog.evaluate(
            (d) =>
                d.contains(window.original) && d.offsetWidth === innerWidth && d.scrollWidth <= innerWidth + 1
        )
    );
    assert((await area.boundingBox()).height > page.viewportSize().height * 0.4);
    await edit();
    if (page.viewportSize().width <= 360) await dialog.locator('.asc-collapse').click();
    else await page.keyboard.press('Escape');
    await dialog.waitFor({ state: 'detached' });
    assert(await area.evaluate((el) => el === window.original));
}

async function config(page) {
    await layout(page, 320);
    const menu = page.locator('.asc-config-menu');
    const actions = page.locator('#asc-config-service');
    assert(await menu.isVisible());
    assert(await actions.isHidden());
    await menu.click();
    assert(await actions.isVisible());
    await menu.click();
    await layout(page, 1280);
    assert(await actions.isVisible());
    assert((await page.locator('[aria-controls=asclash-source-faq]').getAttribute('aria-label')).includes(' · '));
    for (const width of [1280, 768, 320, 360]) {
        await layout(page, width);
        const fits = await page.locator('.asc-yaml-panel summary small').evaluate(label => {
            const original = label.textContent;
            const inside = () => label.getBoundingClientRect().bottom < label.parentElement.getBoundingClientRect().bottom;
            const normal = inside();
            label.textContent = original.replace(/\d+/g, '123456');
            const long = inside();
            label.textContent = original;
            return normal && long;
        });
        assert(fits, 'YAML cursor coordinates cross the divider at ' + width);
        const title = await page.locator('.asclash-source-title').boundingBox();
        const tabs = await page.locator('.asclash-source-switch').boundingBox();
        assert(width >= 1024 ? title.x + title.width <= tabs.x : title.y + title.height <= tabs.y,
            'Source heading precedes the switch at ' + width);
    }
    for (const width of [320, 360, 390, 430, 768, 1280]) {
        await layout(page, width);
        const group = page.locator('.asclash-config-apply .asclash-config-buttons:visible');
        assert.equal(await group.locator('button:visible').count(), 2);
        assert(await group.locator('button:visible').evaluateAll(buttons =>
            buttons.every(button => getComputedStyle(button).overflowWrap === 'normal' &&
                button.scrollWidth <= button.clientWidth + 1)), 'Whole action labels at ' + width);
        const offset = await group.evaluate(el => {
            const bar = el.getBoundingClientRect();
            const buttons = [...el.querySelectorAll('button')].filter(b => b.offsetWidth);
            return buttons[0].getBoundingClientRect().left + buttons.at(-1).getBoundingClientRect().right
                - bar.left - bar.right;
        });
        assert(Math.abs(offset) <= 2, 'Center YAML actions at ' + width);
    }
    for (const width of [1280, 360]) {
        await layout(page, width);
        for (const selector of ['button.asclash-source-title', '.asc-filter-toggle', '.asclash-hints-toggle']) {
            const toggle = page.locator(selector);
            const arrow = () => toggle.evaluate(el => {
                const style = getComputedStyle(el, '::after');
                return [style.width, style.height, Math.sign(new DOMMatrix(style.transform).b)];
            });
            const header = page.locator('.asclash-editor-header');
            const before = await header.boundingBox();
            const left = (await toggle.boundingBox()).x;
            assert.deepEqual(await arrow(), ['7px', '7px', -1], selector);
            await toggle.click();
            assert.deepEqual(await arrow(), ['7px', '7px', 1], selector);
            if (selector !== 'button.asclash-source-title') {
                assert.equal((await header.boundingBox()).height, before.height);
                assert.equal((await toggle.boundingBox()).x, left);
                assert.equal(await toggle.evaluate(el => getComputedStyle(el).boxShadow), 'none');
            }
            if (selector === '.asc-filter-toggle') {
                const panel = await page.locator('#asc-filter-panel').boundingBox();
                const box = await header.boundingBox();
                assert(panel.y >= box.y + box.height);
            }
            await toggle.click();
        }
    }
    const help = page.locator('.asclash-hints-toggle');
    const hints = page.locator('#asclash-apply-hints');
    assert(await hints.isHidden());
    await help.click();
    assert(await hints.isVisible());
    await help.click();
    assert(await hints.isHidden());
    const area = page.locator('#editor.ace_editor');
    await area.waitFor();
    const tools = page.locator('.asc-yaml-panel');
    assert(await tools.locator('summary').evaluate(el => {
        const style = getComputedStyle(el);
        return style.display === 'grid' && parseFloat(style.columnGap) >= 6;
    }), 'Keep the disclosure arrow apart from the YAML tools label');
    await page.setViewportSize({width:390,height:844});
    await page.waitForFunction(() => !document.querySelector('.asc-yaml-panel').open);
    assert((await area.boundingBox()).y < 700);
    await tools.evaluate((el) => (el.open = true));
    await tools.locator('button').filter({ hasText: 'A+' }).click();
    assert.equal(await page.evaluate(() => parseInt(ace.edit('editor').getFontSize(), 10)), 15);
    await tools.locator('input').fill('rules');
    await tools.locator('input').press('Enter');
    assert.equal(await page.evaluate(() => ace.edit('editor').getSelectedText()), 'rules');
    await tools.locator('[aria-pressed]').click();
    assert(!(await page.evaluate(() => ace.edit('editor').session.getUseWrapMode())));
    await tools.locator('[aria-pressed]').click();
    const compareButton = page.locator('.asc-compare');
    for (const width of [1280, 320]) {
        await layout(page, width);
        await compareButton.click();
        const dialog = page.locator('dialog.asc-yaml-diff');
        assert(await dialog.locator('p').isVisible());
        assert(await dialog.evaluate(el => {
            const r = el.getBoundingClientRect();
            return Math.abs(r.left + r.right - innerWidth) < 2 && Math.abs(r.top + r.bottom - innerHeight) < 2;
        }), 'Comparison should be centered at ' + width);
        await page.keyboard.press('Escape');
        await dialog.waitFor({state:'detached'});
        assert(await compareButton.evaluate(el => document.activeElement === el));
    }
    await page.evaluate(() => ace.edit('editor').insert('# draft'));
    const guarded = () =>
        page.evaluate(() => !dispatchEvent(new Event('beforeunload', { cancelable: true })));
    assert(await guarded());
    assert(await page.locator('#asclash-source-fields').isHidden());
    assert(await page.locator('.asclash-source-switch').isVisible());
    const switcher = page.locator('.asclash-source-switch button');
    const draft = await page.evaluate(() => ace.edit('editor').getValue());
    const choose = async key => {
        const header = page.locator('.asclash-editor-header');
        const height = (await header.boundingBox()).height;
        await page.locator('[data-yaml-view="' + key + '"]').click();
        assert.equal((await header.boundingBox()).height, height, 'Stable YAML header in ' + key);
    };
    const prepared = page.locator('.asc-prepared');
    await choose('prepared');
    await prepared.waitFor();
    assert(await prepared.evaluate(node => ace.edit(node).getReadOnly()));
    assert.equal(await prepared.evaluate(node => ace.edit(node).getValue()), draft + '\nrouting-mark: 2\n');
    await page.locator('.asc-yaml-output input[type=search]').fill('routing-mark');
    await page.locator('.asc-yaml-output input[type=search]').press('Enter');
    assert.equal(await prepared.evaluate(node => ace.edit(node).getSelectedText()), 'routing-mark');
    await page.locator('.asc-yaml-output .asc-expand').click();
    assert(await page.locator('dialog .asc-prepared').isVisible());
    await page.keyboard.press('Escape');
    assert(await area.isHidden());
    assert(await page.locator('.asclash-config-apply').isHidden());
    assert(await guarded());
    await choose('changes');
    await page.locator('.asc-new').first().waitFor();
    await page.locator('.asc-yaml-output .asc-expand').click();
    assert(await page.locator('dialog .asc-new').first().isVisible());
    await page.keyboard.press('Escape');
    assert.match(await page.locator('.asc-new').first().textContent(), /routing-mark/);
    await layout(page, 320);
    assert.equal(await page.evaluate(() => window.previewCalls), 1);
    await choose('source');
    await page.evaluate(() => { window.failPreview = true; });
    await choose('prepared');
    await page.locator('.asc-yaml-output button').waitFor();
    await page.evaluate(() => { window.failPreview = false; window.pausePreview = true; });
    await page.locator('.asc-yaml-output button').click();
    await page.waitForFunction(() => Boolean(window.finishPreview));
    await choose('source');
    await page.evaluate(() => { window.pausePreview = false; window.finishPreview(); });
    await page.waitForFunction(() => Object.keys(window.stages).length === 0);
    assert.equal(await page.evaluate(() => ace.edit('editor').getValue()), draft);
    assert(await area.isVisible());
    await switcher.last().click();
    assert(await page.locator('#asclash-source-fields').isVisible());
    const profileToggle = page.locator('button[aria-controls="asclash-subscription-fields"]');
    await profileToggle.click();
    const advanced = page.locator('#asclash-subscription-fields .asc-fold > summary');
    assert.equal(await advanced.evaluate(el => getComputedStyle(el, '::before').content), 'none');
    await advanced.press('Enter');
    assert(await advanced.evaluate(el => el.parentElement.open));
    await advanced.press('Space');
    assert(await advanced.evaluate(el => !el.parentElement.open));
    await profileToggle.click();
    assert.equal(await page.evaluate(() => ace.edit('editor').getValue()), 'mode: global\n');
    await choose('prepared');
    await prepared.waitFor();
    assert.equal(await page.evaluate(() => window.previewMode), 'remote');
    await choose('source');
    assert(await page.evaluate(() => ace.edit('editor').getReadOnly()));
    await switcher.first().click();
    assert.equal(await page.evaluate(() => ace.edit('editor').getValue()), draft);
    await page.evaluate(() => ace.edit('editor').undo());
    assert(await page.evaluate(() => ace.edit('editor').getValue() === window.yaml));
    await page.evaluate(() => ace.edit('editor').redo());
    await switcher.last().click();
    const url = page.locator('input[placeholder="https://…"]');
    await url.fill('https://example.org/changed');
    assert(!await area.isVisible());
    assert(await page.locator('[data-action="activate-remote"]').isDisabled());
    await url.fill('https://example.org/list');
    assert(await area.isVisible());
    await switcher.first().click();
    await page.locator('.asc-compare').click();
    assert.match(await page.locator('.asc-yaml-panes pre').last().innerText(), /# draft/);
    await page.locator('.asc-yaml-panes pre').last().evaluate(el => el.textContent += '\\nlong line '.repeat(200));
    assert(await page.locator('.asc-yaml-panes').evaluate(el => el.scrollHeight > el.clientHeight));
    await page.locator('.asc-yaml-diff button').click();
    await tools.locator('summary').click();
    for (const width of widths) {
        await layout(page, width);
        await fullscreen(page, area, async () => assert(await guarded()));
    }
    await page.evaluate(() => ace.edit('editor').undo());
    assert(!(await guarded()));
    const assistant = page.locator('.asc-filter-tools');
    if (!await assistant.isVisible()) await page.locator('.asc-filter-toggle').click();
    await page.locator('.asclash-editor-actions button').first().click();
    const cancel = page.locator('.asclash-preview-buttons button:last-child');
    await cancel.waitFor();
    assert(await page.locator('.asc-view-switch').isHidden());
    assert(await page.locator('.asc-compare').isVisible());
    assert(await page.evaluate(() => ace.edit('editor').getReadOnly()));
    await cancel.click();
    assert(await page.locator('.asc-view-switch').isVisible());
    assert(
        await page.evaluate(
            () => ace.edit('editor').getValue() === window.yaml && !ace.edit('editor').getReadOnly()
        )
    );
}
async function settings(page) {
    const get = (s) => page.locator(s),
        click = (s) => get(s).first().click();
    const nav = page.locator('.asclash-settings-nav button');
    await nav.nth(3).click();
    assert(await page.locator('.asc-compatibility').isVisible());
    await nav.last().click();
    assert.equal(await page.locator('[data-category=preferences] .asc-subhead').count(), 3);
    await nav.nth(2).click();
    const groups = page.locator('[data-category=bypass] .asc-fold');
    assert.equal(await groups.count(), 4);
    assert(await groups.evaluateAll(nodes => nodes.every(node => {
        const css = getComputedStyle(node.querySelector('summary svg'));
        return css.fill === 'none' && css.stroke === css.color;
    })));
    await layout(page, 1280);
    assert(await page.locator('.asc-settings-heading').evaluate(el => {
        const centers = [...el.children].map(n => { const r = n.getBoundingClientRect(); return r.y + r.height / 2; });
        return Math.abs(centers[0] - centers[1]) <= 1;
    }), 'Search and settings heading must align');
    await groups.last().locator('summary').click();
    assert(await groups.last().evaluate(el => el.open));
    await nav.first().click();
    const apply = page.locator('#asclash-settings-apply');
    for (const width of widths) {
        for (const index of [0, 1, 2, 3, 4]) {
            await nav.nth(index).click();
            await layout(page, width);
            const panel = page.locator('[data-category]:visible');
            assert.equal(await panel.count(), 1);
            assert.equal(await panel.getAttribute('id'), await nav.nth(index).getAttribute('aria-controls'));
            assert(await apply.isVisible());
            assert.equal(await nav.first().evaluate(el => getComputedStyle(el.parentNode).flexDirection), 'row');
            if (!index) {
                const columns = await panel.locator('.asclash-settings-group-content').evaluate(el =>
                    getComputedStyle(el).gridTemplateColumns.split(' ').length);
                assert.equal(columns, 1);
                if (width === 1280) {
                    const tops = await panel.locator('.asclash-settings-modes button').evaluateAll(
                        buttons => buttons.map(b => b.offsetTop));
                    assert.equal(tops.length, 5);
                    assert.equal(new Set(tops).size, 1);
                }
            }
            assert.equal(await nav.nth(index).getAttribute('aria-current'), 'location');
        }
    }
    await nav.first().click();
    await get('.asc-find').first().fill('QUIC');
    await click('.asc-results button');
    assert(await get('#block_quic').isVisible());
    await click('#block_quic');
    assert(await apply.locator('.asclash-settings-action-button').first().isVisible());
    await click('.asclash-settings-draft');
    assert(await get('.asc-review').isVisible());
    assert((await get('.asc-review').innerText()).includes('QUIC'));
    await click('.asc-review button');
    assert(!(await get('#block_quic').isChecked()));
    await click('.asclash-settings-nav button');
    await layout(page, 1280);
    const routeWidth = () => get('.asclash-settings-route').evaluate(el => el.offsetWidth);
    const closedWidth = await routeWidth();
    const iface = page.locator('.asclash-settings-disclosure');
    const summary = iface.locator(':scope > summary');
    assert(await summary.locator('#current-status').isVisible());
    assert(await summary.locator('svg').evaluate(svg => {
        const css = getComputedStyle(svg);
        return css.fill === 'none' && css.stroke === css.color;
    }));
    const original = await summary.innerText();
    await summary.focus();
    await page.keyboard.press('Enter');
    await iface.locator('.asc-interface-help').click();
    assert(await page.locator('#interfaces-faq').isVisible());
    assert(await iface.evaluate(el => el.open));
    await iface.locator('.asc-interface-help').click();
    await summary.click();
    assert.equal(await summary.innerText(), original);
    await click('.asclash-settings-disclosure > summary');
    assert.equal(await routeWidth(), closedWidth);
    assert(await get('#current-status').isVisible());
    assert(await get('.asclash-iface-filter').isVisible());
    for (const width of [320, 360, 480, 768]) {
        await layout(page, width);
        const fits = await get('.asclash-iface-search').evaluate(input => {
            const css = getComputedStyle(input);
            const context = document.createElement('canvas').getContext('2d');
            context.font = getComputedStyle(input, '::placeholder').font;
            return context.measureText(input.placeholder).width <=
                input.clientWidth - parseFloat(css.paddingLeft) - parseFloat(css.paddingRight);
        });
        assert(fits, 'Interface search placeholder clipped at ' + width);
    }
    await layout(page, 1280);
    await click('.asclash-iface-filter button');
    assert.equal(
        await get('.asclash-iface-tile:visible').count(),
        await get('.asclash-iface-tile input:checked').count()
    );
    await click('.asclash-iface-filter button');
    for (const [i, id] of ['tproxy', 'tun', 'mixed', 'redirect_tproxy', 'redirect_tun'].entries()) {
        await click('.asclash-settings-modes button:nth-child(' + (i + 1) + ')');
        assert.equal(await get('#proxy-mode-select').inputValue(), id);
        assert.equal(await get('.asclash-settings-saved-mode').isVisible(), id !== 'redirect_tproxy');
        if (i === 2)
            assert.equal(
                await get('.asclash-settings-modes button:nth-child(3)').textContent(),
                'TPROXY + TUN'
            );
        assert.equal(await get('#tun-stack-select').isVisible(), [1, 2, 4].includes(i));
    }

    await page.locator('.asclash-settings-disclosure').evaluate((el) => (el.open = true));
    await click('#mode_explicit');
    assert(await get('#iface_br-lan').isDisabled());
    assert(await get('#iface_br-lan').isChecked());
    assert.equal(await get('.asclash-iface-tile').count(), 138);
    await click('#iface_lan1');
    await get('.asclash-iface-search').fill('no-such-name');
    assert.equal(await get('.asclash-iface-tile:visible').count(), 0);
    await get('.asclash-iface-search').fill('');
    await click('#auto_detect_lan');
    assert(await get('#iface_br-lan').isEnabled());
    await click('#iface_lan2');
    await click('#auto_detect_lan');
    assert(await get('#iface_lan2').isChecked());
    await click('[id="iface_eth0.127"]');
    assert(await get('[id="iface_eth0.127"]').isChecked());
    const search = get('.asclash-iface-search');
    await search.fill('ETH0.127');
    assert.equal(await get('.asclash-iface-tile:visible').count(), 1);
    await click('#interface-selector [data-action=clear]');
    assert(await get('#iface_lan2').isChecked());
    assert(!(await get('[id="iface_eth0.127"]').isChecked()));
    await search.fill('');
    await click('#interface-selector [data-action=clear]');
    assert.equal(await get('#interface-selector input:checked').count(), 1);
    await click('#mode_exclude');
    assert(await get('#iface_wan').isDisabled());
    await click('#mode_explicit');

    await click('.asclash-settings-modes button:nth-child(2)');
    assert.equal(await get('#proxy-mode-select').inputValue(), 'tun');
    assert.equal(await get('.asclash-settings-route>div span').last().textContent(), 'UDP → TUN');
    await click('.asclash-settings-nav button:nth-child(2)');
    const policy = get('#block_encrypted_dns'), exemptions = get('#encrypted_dns_exempt_ips');
    assert.equal(await policy.inputValue(), 'false');
    assert(await exemptions.isHidden());
    await policy.selectOption('tcp');
    await exemptions.fill('192.0.2.4');
    await click('#block_quic');
    await click('#block_quic');
    assert(!(await get('#block_quic').isChecked()));
    await click('#block_quic');
    await click('.asclash-settings-nav button:nth-child(3)');
    assert((await get('.asclash-bypass-chip').count()) > 0);
    await get('#asclash-direct-subnets').fill('invalid');
    await groups.nth(1).locator('summary').click();
    await click('.asclash-settings-nav button');
    await click('#asclash-settings-apply .asclash-settings-action-button');
    assert.equal(await page.evaluate(() => document.activeElement.id), 'asclash-direct-subnets');
    await click('#asclash-settings-apply .btn:last-child');
    assert.equal(await get('#proxy-mode-select').inputValue(), 'redirect_tproxy');
    assert.equal(await policy.inputValue(), 'false');
    assert.equal(await exemptions.inputValue(), '');
    assert(await exemptions.isHidden());
    assert(!(await get('#block_quic').isChecked()));
    assert(await get('#mode_exclude').isChecked());
    assert(await get('#asclash-settings-apply .btn:last-child').isHidden());
    await get('#asclash-direct-subnets').fill('203.0.113.0/24');
    await page.evaluate(() => (window.fail = true));
    await click('#asclash-settings-apply .asclash-settings-action-button');
    assert(await get('#asclash-settings-apply .btn:last-child').isVisible());
    await page.evaluate(() => (window.fail = false));
    await click('#asclash-settings-apply .asclash-settings-action-button');
    assert(await get('#asclash-settings-apply .btn:last-child').isHidden());
}

async function log(page) {
    await page.waitForFunction(() => typeof window.refresh === 'function');
    await page.evaluate(() => refresh());
    const output = page.locator('pre');
    const options = page.locator('.asc-log-options');
    assert(await options.isVisible());
    assert(await page.locator('#asc-log-source').isHidden());
    await options.click();
    assert(await page.locator('#asc-log-level').isVisible());
    await options.click();
    await layout(page, 320);
    const searchBox = await page.locator('input[type=search]').boundingBox();
    assert(Math.abs(searchBox.y - (await options.boundingBox()).y) < 2);
    const title = await page.locator('.asclash-log-title').boundingBox();
    assert((await page.locator('.asclash-log-title .asc-expand').boundingBox()).y < title.y + 22);
    const copyRow = output.locator('button').first();
    assert((await copyRow.boundingBox()).width >= 44);
    assert(await copyRow.getAttribute('aria-label'));
    await layout(page, 1280);
    const quick = page.locator('.asc-log-shortcuts button');
    assert.equal(await output.locator('[data-tone=error]').count(), 10);
    await quick.nth(1).click();
    assert.equal(await quick.nth(1).getAttribute('aria-pressed'), 'true');
    assert.equal(await page.locator('.asc-log-shortcuts [aria-pressed=true]').count(), 1);
    assert.equal(await output.locator('[data-tone=warning]').count(), 10);
    assert.equal(await output.locator('[data-tone=error]').count(), 0);
    const search = page.locator('input[type=search]');
    await search.fill('[clash] [warning]');
    assert.equal(await output.locator('mark').count(), 10);
    await search.fill('timeout');
    assert.equal(await output.locator('mark').count(), 10);
    await output.locator('button').first().click();
    assert.match(await page.evaluate(() => copied), /timeout/);
    await search.fill('');
    await quick.first().click();
    for (const width of widths) {
        await layout(page, width);
        const line = output.locator('.asc-log-line').first();
        assert.equal(await line.locator('.message').evaluate(el => getComputedStyle(el).fontSize), '12px');
        assert(await line.evaluate(el => el.scrollWidth <= el.clientWidth), 'Log entry wraps inside the column');
        assert.equal(await line.evaluate(el => getComputedStyle(el).gridTemplateColumns.split(' ').length),
            width >= 1280 ? 4 : 3);
        await fullscreen(page, output, async () => {
            const pause = page.locator('.asc-screen button[data-action][aria-pressed]');
            await pause.click();
            const reads = await page.evaluate(() => window.reads);
            await page.evaluate(() => refresh());
            assert.equal(await page.evaluate(() => window.reads), reads);
            await pause.click();
        });
        assert(await output.evaluate((el) => el.scrollHeight - el.scrollTop - el.clientHeight < 3));
    }
    await output.evaluate(el => { el.scrollTop = 0; });
    await page.evaluate(async () => {
        rows.push(rows[0] + ' 1', rows[0] + ' 2');
        await refresh();
    });
    assert.match(await quick.last().innerText(), /2 ↓/);
    await quick.last().click();
    assert.doesNotMatch(await quick.last().innerText(), /↓/);
    await page.locator('.asclash-log-actions button').last().click();
    assert.equal(await page.evaluate(() => copied), await output.textContent());
    await page.evaluate(() => {
        Object.defineProperty(navigator, 'clipboard', { value: undefined, configurable: true });
        document.execCommand = cmd => {
            if (cmd !== 'copy') return false;
            window.fallbackCopy = document.activeElement.value;
            return true;
        };
    });
    await page.locator('.asclash-log-actions button').last().click();
    assert.equal(await page.evaluate(() => fallbackCopy), await output.textContent());
    assert.equal(await page.locator('.asclash-log textarea').count(), 0);
}

async function diagnostics(page) {
    for (const [width, count] of [[1280, 2], [360, 1]]) {
        await layout(page, width);
        assert.equal(await page.locator('.asclash-diagnostics-overview').evaluate(el =>
            getComputedStyle(el).gridTemplateColumns.split(' ').length), count);
    }
    const priorities = page.locator('.asc-priorities .asclash-diagnostics-attention');
    assert.equal(await priorities.count(), 1);
    assert(await priorities.evaluate(el => Boolean(el.compareDocumentPosition(
        document.querySelector('.asclash-diagnostics-overall')) & Node.DOCUMENT_POSITION_FOLLOWING)));
    assert(await page.locator('.asc-check-counts [data-count="0"]').count() > 0);
    const operations = page.locator('#asclash-operations');
    await page.locator('#asclash-operations[open]').waitFor();
    await operations.getByText('MetaCubeX/mihomo', { exact: true }).waitFor();
    assert.equal(await operations.locator(':scope > div [data-tone=warning]').count(), 2);
    await layout(page, 320);
    assert(await operations.locator('summary').evaluate(el =>
        el.querySelector('.asc-result').getBoundingClientRect().top >= el.querySelector('strong').getBoundingClientRect().bottom));
    await operations.locator('summary').click();
    const maintenance = page.locator('#asclash-diag-maintenance');
    assert.equal(await page.locator('.asclash-diagnostics-detail-card:not(.asc-fold)').count(), 0);
    assert.equal(await page.locator('.asc-diag-group > summary .asc-result').count(), 6);
    const lists = page.locator('details[data-check=lists]');
    assert(await lists.locator('#asclash-diag-lists').evaluate(el => parseFloat(getComputedStyle(el).paddingLeft) >= 10),
        'Lists must have an inset inside the panel');
    assert.equal(await lists.locator('.asc-list-cycle > *').count(), 3);
    const wasOpen = await lists.evaluate(el => el.open);
    await lists.evaluate(el => el.open = true);
    const performance = lists.locator('.asclash-diagnostics-detail-card').last();
    await performance.locator(':scope > summary').click();
    const plan = performance.locator('.asc-firewall-plan');
    await plan.waitFor();
    assert.match(await plan.innerText(), /(?:Active rules changed|Изменились действующие правила) × 2/);
    assert(await plan.evaluate(el => el.scrollWidth <= el.clientWidth + 1));
    await performance.locator(':scope > summary').click();
    await lists.evaluate((el, open) => el.open = open, wasOpen);
    const maintenanceFold = page.locator('[data-check=maintenance]');
    if (!await maintenanceFold.evaluate(e => e.open)) await maintenanceFold.locator(':scope > summary').click();
    const maintenanceButtons = maintenance.locator('button.btn');
    const autoResult = maintenance.locator('.asc-operations [data-operation=migrate]');
    assert((await autoResult.innerText()).includes('2.0 KiB'));
    assert.equal(await maintenance.locator('.asc-storage-row').count(), 4);
    assert.deepEqual(await page.evaluate(() => window.maintenanceCalls), []);
    assert((await maintenance.textContent()).includes('.config-upgrade-conflict.ABC123'));
    assert(await maintenanceButtons.last().isDisabled());
    await maintenanceButtons.first().click();
    await maintenance.locator('summary').first().click();
    await layout(page, 320);
    assert((await autoResult.innerText()).includes('2.0 KiB'));
    await maintenanceButtons.last().click();
    await page.waitForFunction(() => document.querySelector('#asclash-diag-maintenance')?.innerText.includes('900 B'));
    assert(await maintenanceButtons.last().isDisabled());
    await maintenance.locator('.asc-history summary').click();
    assert.equal(await maintenance.locator('.asc-history .asc-operation').count(), 2);
    for (const width of [320, 1280]) {
        await layout(page, width);
        assert(await maintenance.locator('.asc-history .asc-operation').first().evaluate(row => {
            const box = row.closest('details').getBoundingClientRect();
            const r = row.getBoundingClientRect();
            return r.left >= box.left + 10 && r.right <= box.right - 10 && row.scrollWidth <= row.clientWidth;
        }), 'Operation history needs gutters and wrapping');
    }
    assert((await maintenance.locator('.asc-operations [data-operation=cleanup]').innerText()).includes('900 B'));
    assert.deepEqual(await page.evaluate(() => window.maintenanceCalls), ['scan', 'cleanup']);
    await layout(page, 320);
    await layout(page, 1280);
    const filter = page.locator('.asc-check-bar button');
    const refresh = page.locator('.asclash-diagnostics-toolbar button').first();
    const dns = page.locator('#asclash-diag-dns');
    await page.locator('.asclash-diagnostics-toolbar input').click();
    await filter.click();
    assert(await dns.isVisible());
    assert(await operations.isVisible());
    assert.equal(await page.locator('.asc-operation-alert a').count(), 2);
    await operations.locator('summary').click();
    await refresh.click();
    await operations.locator('[data-tone=warning]').first().waitFor();
    assert(await operations.isVisible());
    assert(await page.locator('.asc-advice').isHidden());
    assert.equal(await page.locator('.asclash-diagnostics-attention li:not([data-state=warning]):not([data-state=error])').count(), 0);
    assert((await dns.textContent()).includes('TCP/853 · 8 / UDP/853 · 0'));
    assert(await page.locator('#asclash-diag-network').isHidden());
    await filter.click();
    await dns.locator('button').first().click();
    await page.waitForFunction(() =>
        document.querySelector('.asclash-diagnostics-probe-results')?.innerText.includes('TCP')
    );
    assert.equal(await dns.locator('.asclash-diagnostics-probe-row').count(), 3);
    assert.equal(await dns.locator('.asclash-diagnostics-probe-transport').count(), 3);
    assert(!(await dns.textContent()).includes('127.0.0.1:5054'));
    await dns.locator('.asclash-diagnostics-help summary').click();
    await refresh.click();
    assert(await dns.locator('.asclash-diagnostics-help').evaluate((el) => el.open));
    await page.evaluate(() => (window.fail = true));
    await refresh.click();
    await page.locator('.asclash-diagnostics-meta [data-state=warning]').waitFor();
    await page.evaluate(() => (window.fail = false));
    await refresh.click();
    await page.locator('.asclash-diagnostics-meta [data-state=warning]').waitFor({ state: 'hidden' });
    await page.locator('.asclash-diagnostics-toolbar button').nth(1).click();
    assert(await page.evaluate(() => copied.length > 50));
    for (const width of widths) await layout(page, width);
    const networkToggle = page.locator('.asc-diag-group:has(#asclash-diag-network) > summary');
    assert(await page.locator('#asclash-diag-network').isHidden());
    await networkToggle.click();
    const info = page.locator('.asclash-route-sample [data-tone=info]');
    await info.waitFor();
    for (const width of [320, 1280]) {
        await layout(page, width);
        assert(await info.evaluate(el => el.nextElementSibling.getBoundingClientRect().top >=
            el.getBoundingClientRect().bottom + 4), 'Separate Fake-IP status and route hint');
    }
    await page.evaluate(() => (window.lanBlocked = 5));
    await refresh.click();
    await info.waitFor({ state: 'detached' });
    assert.equal(await page.locator('.asclash-route-sample .alert-message').count(), 0);
    await refresh.click();
    await info.waitFor();
    await networkToggle.click();
    await page.evaluate(() => (window.routeConflict = true));
    await refresh.click();
    const warning = page.locator('.asclash-route-sample .alert-message');
    await warning.waitFor();
    await filter.click();
    assert(await page.locator('#asclash-diag-network').isVisible());
    for (const width of widths) await layout(page, width);
    await page.evaluate(() => (window.routeConflict = false));
    await refresh.click();
    await warning.waitFor({ state: 'detached' });
    await page.evaluate(() => (window.listReport = 'cycle|deferred|1730000001|update\nsubscription|dns|5|3'));
    await refresh.click();
    const reason = lists.locator('.asc-list-cycle span').filter({ hasText: '3 / 5' });
    await reason.waitFor({ state: 'attached' });
    await lists.evaluate(el => el.open = true);
    assert.match(await reason.innerText(), /Proxy IPs unchanged|IP-адреса прокси не изменились/);
    for (const width of [320, 1280]) await layout(page, width);
    await page.evaluate(() => (window.listReport = ''));
    await refresh.click();
    await reason.waitFor({ state: 'detached' });
    await page.evaluate(() => {
        const checkedAt = Math.floor(Date.now() / 1000);
        window.recoveryReport = { state: 'retry-delay', checkedAt, retryAt: checkedAt + 300 };
    });
    await refresh.click();
    const retry = page.getByText(/Next startup attempt from|Следующая попытка запуска с/).first();
    await retry.waitFor();
    for (const width of [320, 1280]) await layout(page, width);
    await page.evaluate(() => (window.recoveryReport = { state: 'monitoring', checkedAt: Date.now() / 1000 }));
    await refresh.click();
    await retry.waitFor({ state: 'detached' });
}

const checks = { status, config, settings, diagnostics, log };
async function checkHeadings(page, name) {
    const sections = {
        status: ['.asc-summary h3', '.asclash-kernel h3', '.asc-applied > h3'],
        config: ['.asclash-source-title b', '.asclash-editor-title'],
        settings: ['.asclash-settings-group-title'],
        diagnostics: ['.asclash-diagnostics-overall h3', '#asclash-diag-dns h3'],
        log: []
    };
    for (const selector of sections[name]) {
        const heading = page.locator(selector + ':visible').first();
        assert(await heading.evaluate(el => {
            const css = getComputedStyle(el);
            const band = [el, el.parentElement, el.parentElement.parentElement].some(node => {
                const style = getComputedStyle(node);
                return style.backgroundImage.includes('linear-gradient') && style.borderInlineStartWidth === '3px';
            });
            return band && css.fontSize === '16px' && css.textTransform === 'none' &&
                el.scrollWidth <= el.clientWidth + 1;
        }), 'Section heading ' + selector);
    }
    const divider = {
        status: '.asclash-service-head', config: '.asc-yaml-panel summary',
        settings: '.asclash-ifaces', log: '.asclash-log-head'
    }[name];
    if (divider) assert(await page.locator(divider).first().evaluate(el =>
        getComputedStyle(el).borderImageSource.includes('linear-gradient')), 'Divider ' + divider);
}

async function run(browser, name, dark, language) {
    const page = await browser.newPage({
        viewport: { width: 360, height: 820 },
        colorScheme: dark ? 'dark' : 'light'
    });
    const errors = [];
    page.setDefaultTimeout(6000);
    page.on('pageerror', (error) => errors.push(error.message));
    try {
        await page.route('**/*', (route) => {
            const url = new URL(route.request().url());
            if (url.origin !== 'http://luci.test') return route.abort();
            if (url.pathname === '/')
                return route.fulfill({
                    contentType: 'text/html',
                    body: '<!doctype html><header>OpenWrt / ASClash</header><main></main>'
                });
            const asset = url.pathname.split('/').pop();
            if (!/^[a-z0-9_-]+\.js$/i.test(asset)) return route.abort();
            return route.fulfill({ contentType: 'application/javascript', body: view('ace/' + asset) });
        });
        await page.goto('http://luci.test/');
        await page.addStyleTag({
            content: `
* {box-sizing:border-box}
dialog {margin:0;padding:0}
main input[type=search].asc-find {margin-bottom:8px}
body {margin:0;background:${dark ? '#222' : '#f4f6fa'};color:${dark ? '#e9f1fe' : '#172639'};font:15px sans-serif}
header {position:sticky;top:0;padding:12px 4%;z-index:10;background:#292929;color:white}
main {width:94%;max-width:1040px;margin:16px auto}
button,input,select {font:inherit;color:inherit}
button {border:1px solid #8794a3;background:transparent;padding:6px 12px}
input[type=checkbox]:checked::after {content:"✓"!important}
`
        });
        await page.evaluate(mount, {
            name,
            source: view(name + '.js'),
            utils,
            kernel: view('kernel.js'),
            dict: language === 'ru' ? ru : {}
        });
        const root = page.locator(name === 'settings' ? '.asclash-settings-page' : '.asclash-' + name);
        const surface = await root.evaluate((el) =>
            getComputedStyle(el).getPropertyValue('--asc-surface').trim()
        );
        assert.equal(surface, dark ? '#27292b' : '#fff');
        const accent = await root.evaluate(el => getComputedStyle(el).getPropertyValue('--asc-accent').trim());
        assert.equal(accent, dark ? '#8dcbff' : '#17669e');
        if (name === 'config' || name === 'log') {
            const label = await root.locator('.asc-expand').getAttribute('aria-label');
            assert.equal(label, language === 'ru' ? 'На весь экран' : 'Full screen');
        }
        assert(await root.evaluate(el => {
            const css = getComputedStyle(el);
            const backing = getComputedStyle(el, '::before');
            return css.maskImage === 'none' && backing.maskImage.includes('linear-gradient') &&
                backing.pointerEvents === 'none' && parseFloat(css.paddingLeft) >= 12;
        }), 'Shared page surface and gutters');
        for (const width of [1280, 320, 360]) {
            await layout(page, width);
            await checkHeadings(page, name);
            const action = {
                status: '.asclash-kernel-actions button', config: '.asclash-source-switch button',
                diagnostics: '.asclash-diagnostics-toolbar button', settings: '.asclash-settings-modes button',
                log: '.asc-log-shortcuts button'
            }[name];
            const sizes = await root.evaluate((el, selector) => {
                const size = node => getComputedStyle(node).fontSize;
                return [size(el), size(el.querySelector('footer')), size(el.querySelector(selector))];
            }, action);
            assert.deepEqual(sizes, ['14px', '13px', '14px'], name + ' typography at ' + width);
            assert(await root.locator('footer').evaluate(el => {
                const bounds = el.getBoundingClientRect();
                const rows = new Map();
                for (const child of el.children) {
                    const rect = child.getBoundingClientRect();
                    if (rect.width) rows.set(rect.top, [rows.get(rect.top)?.[0] ?? rect.left, rect.right]);
                }
                return rows.size > 0 && [...rows.values()].every(([left, right]) =>
                    Math.abs(left + right - bounds.left - bounds.right) <= 2);
            }), 'Center each footer row at ' + width);
        }
        assert.equal(await root.locator('footer a').first().evaluate(el => getComputedStyle(el).color),
            dark ? 'rgb(141, 203, 255)' : 'rgb(23, 102, 158)');
        assert(await root.evaluate(el =>
            [...el.querySelectorAll('.asclash-config-card, .asclash-diagnostics-card, .asclash-log-card, .asclash-service, .asclash-kernel, [data-category]')]
                .filter(node => node.clientWidth)
                .every(node => getComputedStyle(node).borderLeftWidth === '0px')
        ), 'Main sections should share the page surface');
        if (process.env.LUCI_SCREENSHOTS && language === 'ru') {
            const directory = process.env.LUCI_SCREENSHOTS;
            fs.mkdirSync(directory, { recursive: true });
            if (name === 'config') await page.locator('#editor.ace_editor').waitFor();
            if (name === 'status') await page.locator('.asclash-smart-node[data-leading=true]').first().waitFor();
            if (name === 'log') await page.evaluate(() => refresh());
            for (const width of [1280, 360]) {
                await layout(page, width);
                const file = name + '-' + (dark ? 'dark' : 'light') + '-' + width + '.png';
                if (name === 'config')
                    await page.locator('.asc-yaml-panel').evaluate((el, desktop) => (el.open = desktop), width > 800);
                // A full-page capture would otherwise paint the sticky bar across the editor.
                await page.screenshot({
                    path: path.join(directory, file), fullPage: true,
                    style: '.asclash-config-apply, #asclash-settings-apply { position:static !important }'
                });
                if (name === 'settings') {
                    const panel = page.locator('.asclash-settings-disclosure');
                    await panel.evaluate(el => el.open = true);
                    const search = panel.locator('.asclash-iface-search');
                    await search.fill('br-');
                    await search.blur();
                    await panel.screenshot({ path: path.join(directory, 'interfaces-' + file),
                        style: '#asclash-settings-apply, .asclash-settings-nav, header { position:static !important }' });
                    await search.fill('');
                    await panel.evaluate(el => el.open = false);
                    const tabs = page.locator('.asclash-settings-nav button');
                    await tabs.nth(2).click();
                    await page.locator('[data-category=bypass]').screenshot({ path: path.join(directory, 'bypass-' + file),
                        style: '#asclash-settings-apply, .asclash-settings-nav, header { position:static !important }' });
                    await tabs.first().click();
                } else if (name === 'config') {
                    await page.locator('.asc-compare').click();
                    await page.locator('dialog.asc-yaml-diff').screenshot({ path: path.join(directory, 'compare-' + file) });
                    await page.keyboard.press('Escape');
                } else if (name === 'diagnostics') {
                    const lists = page.locator('details[data-check=lists]');
                    const opened = await lists.evaluate(el => el.open);
                    await lists.evaluate(el => el.open = true);
                    await lists.screenshot({ path: path.join(directory, 'lists-' + file), style: 'header { position:static !important }' });
                    await lists.evaluate((el, value) => el.open = value, opened);
                }
            }
            await page.evaluate(() => window.scrollTo(0, 0));
        }
        await checks[name](page);
        const broken = await page.evaluate(() => {
            const ids = Array.from(document.querySelectorAll('main [id]'), el => el.id).filter(Boolean);
            const refs = Array.from(document.querySelectorAll('main [aria-controls]'),
                el => el.getAttribute('aria-controls').split(/\s+/)).flat();
            return [...ids.filter((id, i) => ids.indexOf(id) !== i),
                ...refs.filter(id => id && !document.getElementById(id))];
        });
        assert.deepEqual(broken, [], 'Duplicate identifier or broken control reference');
        assert.deepEqual(errors, []);
        console.log('PASS', name, language, dark ? 'dark' : 'light');
    } catch (error) {
        console.error('FAIL', name, language, dark ? 'dark' : 'light', page.viewportSize(), errors);
        throw error;
    } finally {
        await page.close();
    }
}

async function main() {
    const names = process.argv.length > 2 ? process.argv.slice(2) : Object.keys(checks);
    const browser = await chromium.launch({ channel: process.env.LUCI_BROWSER || 'chrome' });
    try {
        for (const name of names) {
            assert(Object.hasOwn(checks, name), 'Unknown view ' + name);
            for (const language of ['en', 'ru'])
                for (const dark of [false, true]) await run(browser, name, dark, language);
        }
    } finally {
        await browser.close();
    }
}
main().catch((error) => {
    console.error(error);
    process.exitCode = 1;
});
