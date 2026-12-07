/**
 * Paddle for FaxStore - by Weblutions
 *
 * Paddle is a merchant of record: it charges the customer, works out and pays sales tax and VAT, and handles disputes.
 * Each checkout becomes a Paddle transaction that opens in Paddle's overlay at /paddle/pay (the default payment link to
 * set in Paddle). Orders complete when the customer returns or when Paddle's webhook arrives, whichever is first.
 * A client-side token starting with test_ uses Paddle's sandbox. Settings are in apps/configs/paddle.json.
 */
const crypto = require('crypto');
const { log } = require('../src/utils/log');

const VERSION = '1.0.0';
const APP_ID = 'paddle';
const DEFAULTS = {apiKey: '', clientToken: '', webhookSecret: '', label: 'Pay with Paddle', taxCategory: 'standard'};
const TAX = ['standard', 'digital-goods', 'ebooks', 'saas', 'software-programming-services', 'implementation-services', 'professional-services', 'training-services', 'website-hosting'];

module.exports = async function(app, connection, bot, faxstore) {
    if(!faxstore.payments?.register) return log(`@BOLD@RED[PADDLE]: @RESETPaddle needs FaxStore 3.4.0 or newer. Update FaxStore to use it.`);
    const {getUserInfo, hasPermission, createAuditLog, config} = faxstore.core;
    const db = (sql, params = []) => connection.promise().query(sql, params).then(r => r[0]);
    const site = async () => (await db('SELECT * FROM sitesettings WHERE id = 1'))[0] || {};
    const domain = String(config.siteInformation.domain || '').replace(/\/+$/, '');
    const cfg = faxstore.apps.config(APP_ID, DEFAULTS);
    const sandbox = () => cfg.get().clientToken.startsWith('test_');

    async function paddle(path, body) {
        const res = await fetch(`https://${sandbox() ? 'sandbox-' : ''}api.paddle.com${path}`, {method: body ? 'POST' : 'GET', body: body && JSON.stringify(body), headers: {Authorization: `Bearer ${cfg.get().apiKey}`, 'Content-Type': 'application/json'}});
        const json = await res.json().catch(() => ({}));
        if(!res.ok) throw new Error(`Paddle ${res.status}: ${json.error?.detail || json.error?.code || 'request failed'}`);
        return json.data;
    }

    async function outcome(txn) {
        if(txn.status === 'canceled') return {status: 'failed', message: 'Paddle payment cancelled.'};
        if(!['paid', 'completed'].includes(txn.status)) return {status: 'pending'};
        const customer = txn.customer_id ? await paddle(`/customers/${txn.customer_id}`).catch(() => null) : null;
        return {status: 'paid', id: txn.id, processorFee: (Number(txn.details?.totals?.fee || 0) / 100).toFixed(2), email: customer?.email || null, name: customer?.name || null};
    }

    faxstore.payments.register(APP_ID, {
        name: 'Paddle', label: cfg.get().label, icon: 'fa-solid fa-credit-card',
        enabled: () => !!(cfg.get().apiKey && cfg.get().clientToken),
        async create(checkout) {
            const cents = v => Math.round(Number(v) * 100);
            const lines = checkout.items.map(i => ({name: i.name, amount: cents(i.paid ?? i.amount)}));
            if(checkout.tax > 0) lines.push({name: 'Service Fee', amount: cents(checkout.tax)});
            // Item prices after a discount can be a cent out once rounded, so the largest line takes the difference
            lines.reduce((a, b) => (b.amount > a.amount ? b : a)).amount += cents(checkout.total) - lines.reduce((t, l) => t + l.amount, 0);
            const txn = await paddle('/transactions', {
                currency_code: checkout.currency,
                custom_data: {checkoutId: checkout.id, userId: checkout.user.id},
                items: lines.filter(l => l.amount > 0).map(l => ({quantity: 1, price: {
                    description: l.name.slice(0, 500), name: l.name.slice(0, 150),
                    unit_price: {amount: String(l.amount), currency_code: checkout.currency},
                    product: {name: l.name.slice(0, 150), tax_category: cfg.get().taxCategory}
                }}))
            });
            return {url: `${domain}/paddle/pay?_ptxn=${txn.id}`, reference: txn.id};
        },
        verify: async checkout => outcome(await paddle(`/transactions/${encodeURIComponent(checkout.reference)}`))
    });

    app.get('/paddle/pay', async (req, res) => {
        if(!req.isAuthenticated()) return res.redirect(`/login?redirect=${encodeURIComponent(req.originalUrl)}`);
        const checkout = await faxstore.payments.find({gateway: APP_ID, reference: String(req.query._ptxn || '')});
        if(!checkout || checkout.userId !== String(req.user.id)) return res.redirect('/cart');
        if(checkout.status === 'complete') return res.redirect(`/user/${req.user.id}`);
        res.render('apps/paddle-pay', {userInfo: await getUserInfo(req, res), siteInfo: await site(), checkout, paddle: {token: cfg.get().clientToken, sandbox: sandbox()}});
    });

    // Signed with the endpoint's secret key over "timestamp:raw body"
    app.post('/webhooks/paddle', async (req, res) => {
        const secret = cfg.get().webhookSecret;
        const sig = Object.fromEntries(String(req.headers['paddle-signature'] || '').split(';').map(part => part.split('=')));
        const expected = secret ? crypto.createHmac('sha256', secret).update(`${sig.ts}:`).update(req.rawBody || '').digest('hex') : '';
        const valid = expected && /^[a-f0-9]{64}$/.test(sig.h1 || '') && crypto.timingSafeEqual(Buffer.from(sig.h1), Buffer.from(expected)) && Math.abs(Date.now() / 1000 - Number(sig.ts)) < 300;
        if(!valid) return res.sendStatus(401);
        const txn = req.body?.data;
        if(['transaction.paid', 'transaction.completed'].includes(req.body?.event_type) && txn?.id) {
            const checkout = await faxstore.payments.find({gateway: APP_ID, reference: txn.id});
            const result = checkout && checkout.status !== 'complete' ? await outcome(txn) : null;
            if(result?.status === 'paid') await faxstore.payments.complete(checkout.id, result);
        }
        res.sendStatus(200);
    });

    async function owner(req, res) {
        if(!req.isAuthenticated()) return void res.redirect('/login');
        const user = await getUserInfo(req, res);
        if(hasPermission(user, 'OWNER')) return user;
        res.render('utils/403', {userInfo: user, siteInfo: await site()});
    }

    app.get('/staff/paddle', async (req, res) => {
        const user = await owner(req, res);
        if(!user) return;
        const c = cfg.get();
        const [month] = await db('SELECT COUNT(*) AS count, COALESCE(SUM(total), 0) AS total, COALESCE(SUM(processorFee), 0) AS fees FROM payments WHERE method = ? AND createdAt >= ?', ['via Paddle', String(Date.now() - 30 * 86400000)]);
        res.render('apps/paddle-settings', {user, settings: await site(), paddle: {month, config: c, saved: {apiKey: !!c.apiKey, webhookSecret: !!c.webhookSecret}, sandbox: sandbox(), domain, taxCategories: TAX}});
    });

    app.post('/backend/paddle/settings', async (req, res) => {
        if(!await owner(req, res)) return;
        const b = req.body || {}, c = cfg.get(), text = (v, max = 300) => String(v ?? '').trim().slice(0, max);
        // Secrets aren't shown on the page, so a blank field keeps the saved one
        cfg.update({
            apiKey: text(b.apiKey) || c.apiKey, webhookSecret: text(b.webhookSecret) || c.webhookSecret, clientToken: text(b.clientToken),
            label: text(b.label, 60) || DEFAULTS.label, taxCategory: TAX.includes(b.taxCategory) ? b.taxCategory : 'standard'
        });
        faxstore.payments.get(APP_ID).label = cfg.get().label;
        createAuditLog(req.user.id, 'Paddle Settings', 'updated the Paddle settings.');
        const token = cfg.get().clientToken;
        const warn = token && !/^(test|live)_/.test(token) ? "Settings saved, but the client-side token should start with test_ or live_. Check you've copied the right one." : null;
        res.redirect(`/staff/paddle?n=${encodeURIComponent(warn || 'Paddle settings saved.')}&nc=${warn ? 'orange' : 'green'}`);
    });

    faxstore.apps.register({
        id: APP_ID, name: 'Paddle', version: VERSION, author: 'Weblutions', icon: 'credit-card', url: 'https://docs.weblutions.com',
        description: 'Sell through Paddle, a merchant of record that handles sales tax, VAT and disputes for you.',
        staffPage: {name: 'Paddle', link: '/staff/paddle', icon: 'credit-card', id: APP_ID}
    }, __filename);
};
