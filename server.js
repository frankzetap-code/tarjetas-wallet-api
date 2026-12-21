import express from 'express';
import cors from 'cors';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import crypto from 'crypto';
import { createClient } from '@supabase/supabase-js';

const app = express();
app.use(cors());
app.use(express.json());

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_ROLE_KEY
);

const JWT_SECRET = process.env.JWT_SECRET || 'cambia-esto-en-render';
const ISSUER_ID = process.env.GOOGLE_ISSUER_ID;
const SA_EMAIL = process.env.GOOGLE_SERVICE_ACCOUNT_EMAIL || process.env.GOOGLE_CLIENT_EMAIL;
const PRIVATE_KEY = (process.env.GOOGLE_PRIVATE_KEY || '').replace(/\\n/g, '\n').trim();

// ---------- MIDDLEWARE AUTH ----------
function requireAuth(role) {
  return (req, res, next) => {
    const auth = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7) : null;
    if (!token) return res.status(401).json({ error: 'Token requerido' });
    try {
      const payload = jwt.verify(token, JWT_SECRET);
      if (role && payload.role !== role) {
        return res.status(403).json({ error: 'Sin permisos' });
      }
      req.user = payload;
      next();
    } catch {
      return res.status(401).json({ error: 'Sesión inválida o expirada' });
    }
  };
}

// ---------- GOOGLE WALLET HELPERS ----------
async function getGoogleAccessToken() {
  if (!SA_EMAIL || !PRIVATE_KEY) {
    throw new Error('Faltan SA_EMAIL o PRIVATE_KEY en Render');
  }
  const now = Math.floor(Date.now() / 1000);
  const assertion = jwt.sign(
    {
      iss: SA_EMAIL,
      scope: 'https://www.googleapis.com/auth/wallet_object.issuer',
      aud: 'https://oauth2.googleapis.com/token',
      iat: now,
      exp: now + 3600
    },
    PRIVATE_KEY,
    { algorithm: 'RS256' }
  );
  const r = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion
    })
  });
  const data = await r.json();
  if (!r.ok || !data.access_token) {
    throw new Error(`Error OAuth Google: ${JSON.stringify(data)}`);
  }
  return data.access_token;
}

async function ensureLoyaltyClass(classId, biz) {
  const accessToken = await getGoogleAccessToken();
  const baseUrl = 'https://walletobjects.googleapis.com/walletobjects/v1/loyaltyClass';
  const classUrl = `${baseUrl}/${encodeURIComponent(classId)}`;

  const check = await fetch(classUrl, {
    headers: { Authorization: `Bearer ${accessToken}` }
  });
  if (check.ok) return;

  const logoUrl = (process.env.WALLET_LOGO_URL || '').trim();
  if (!logoUrl.startsWith('https://')) {
    throw new Error('Configura WALLET_LOGO_URL con una URL HTTPS directa a PNG/JPG');
  }

  const name = (biz?.name || 'Racha SaaS').trim().slice(0, 40);
  const body = {
    id: classId,
    issuerName: name,
    programName: name,
    localizedIssuerName: {
      defaultValue: { language: 'es-419', value: name }
    },
    localizedProgramName: {
      defaultValue: { language: 'es-419', value: name }
    },
    reviewStatus: 'UNDER_REVIEW',
    programLogo: {
      sourceUri: { uri: logoUrl },
      contentDescription: { defaultValue: { language: 'es-419', value: name } }
    }
  };

  console.log('CREATING_LOYALTY_CLASS:', { classId, logoUrl, reviewStatus: body.reviewStatus });

  const res = await fetch(baseUrl, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${accessToken}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify(body)
  });

  const text = await res.text();
  if (!res.ok) {
    console.error('LOYALTY_CLASS_RAW_ERROR:', res.status, text);
    throw new Error(`loyaltyClass ${res.status}: ${text}`);
  }
}

function signWalletSaveUrl(classId, objectId, card, biz) {
  if (!SA_EMAIL || !PRIVATE_KEY || !ISSUER_ID) {
    throw new Error('Faltan credenciales de Google Wallet en Render');
  }

  const loyaltyObject = {
    id: objectId,
    classId,
    state: 'ACTIVE',
    accountId: card.id,
    accountName: card.customer_name || 'Cliente',
    loyaltyPoints: {
      balance: { int: card.stamps || 0 },
      label: 'Sellos'
    },
    textModulesData: [
      {
        header: 'Premio',
        body: biz.reward || '1 Producto Gratis',
        id: 'reward'
      }
    ]
  };

  if (biz.lat && biz.lng) {
    loyaltyObject.locations = [{ latitude: Number(biz.lat), longitude: Number(biz.lng) }];
  }

  const payload = {
    iss: SA_EMAIL,
    aud: 'google',
    typ: 'savetowallet',
    iat: Math.floor(Date.now() / 1000),
    origins: ['https://sechdigital.netlify.app'],
    payload: {
      loyaltyObjects: [loyaltyObject]
    }
  };

  const token = jwt.sign(payload, PRIVATE_KEY, { algorithm: 'RS256' });
  return `https://pay.google.com/gp/v/save/${token}`;
}

async function patchWalletObject(objectId, patchBody) {
  const accessToken = await getGoogleAccessToken();
  const url = `https://walletobjects.googleapis.com/walletobjects/v1/loyaltyObject/${encodeURIComponent(objectId)}`;
  const r = await fetch(url, {
    method: 'PATCH',
    headers: {
      Authorization: `Bearer ${accessToken}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify(patchBody)
  });
  if (!r.ok) {
    const errText = await r.text();
    throw new Error(`Error PATCH Wallet: ${errText}`);
  }
}

// ---------- 1. LOGIN SUPER ADMIN ----------
app.post('/api/admin/login', (req, res) => {
  const { username, password } = req.body;
  if (
    username === process.env.SUPER_ADMIN_USER &&
    password === process.env.SUPER_ADMIN_PASS
  ) {
    const token = jwt.sign({ role: 'admin', username }, JWT_SECRET, { expiresIn: '12h' });
    return res.json({ token });
  }
  return res.status(401).json({ error: 'Credenciales incorrectas' });
});

// Listar / asignar planes (solo Super Admin)
app.get('/api/admin/businesses', requireAuth('admin'), async (_req, res) => {
  const { data, error } = await supabase.from('businesses').select('*');
  if (error) return res.status(500).json({ error: error.message });
  res.json(data);
});

app.post('/api/admin/businesses', requireAuth('admin'), async (req, res) => {
  const { name, slug, owner_email, password, plan, price_pen, reward, staff_pin } = req.body;
  const password_hash = await bcrypt.hash(password || '123456', 10);
  const { data, error } = await supabase
    .from('businesses')
    .insert({
      name,
      slug,
      owner_email,
      password_hash,
      plan: plan || 'basico',
      price_pen: price_pen || 49,
      reward: reward || '1 Producto Gratis',
      staff_pin: staff_pin || '1234'
    })
    .select()
    .single();
  if (error) return res.status(500).json({ error: error.message });
  res.json(data);
});

app.patch('/api/admin/businesses/:id', requireAuth('admin'), async (req, res) => {
  const { plan, price_pen, reward, staff_pin, lat, lng, radius_meters } = req.body;
  const { data, error } = await supabase
    .from('businesses')
    .update({ plan, price_pen, reward, staff_pin, lat, lng, radius_meters })
    .eq('id', req.params.id)
    .select()
    .single();
  if (error) return res.status(500).json({ error: error.message });
  res.json(data);
});

// ---------- 2. LOGIN NEGOCIO ----------
app.post('/api/biz/login', async (req, res) => {
  const { email, password } = req.body;
  const { data: biz } = await supabase
    .from('businesses')
    .select('*')
    .eq('owner_email', email)
    .single();
  if (!biz) return res.status(401).json({ error: 'Negocio no encontrado' });
  const ok = await bcrypt.compare(password, biz.password_hash || '');
  if (!ok) return res.status(401).json({ error: 'Contraseña incorrecta' });
  const token = jwt.sign({ role: 'biz', bizId: biz.id, name: biz.name }, JWT_SECRET, {
    expiresIn: '12h'
  });
  res.json({ token, business: { id: biz.id, name: biz.name, slug: biz.slug, lat: biz.lat, lng: biz.lng } });
});

// ---------- 3. ALTA DE CLIENTE POR QR + GOOGLE WALLET ----------
app.post('/api/public/join/:slug', async (req, res) => {
  try {
    const { customer_name } = req.body;
    const { data: biz } = await supabase
      .from('businesses')
      .select('*')
      .eq('slug', req.params.slug)
      .single();
    if (!biz) return res.status(404).json({ error: 'Negocio no encontrado' });

    const { data: card, error } = await supabase
      .from('cards')
      .insert({ business_id: biz.id, customer_name, stamps: 0 })
      .select()
      .single();
    if (error) return res.status(500).json({ error: error.message });

    const classId = `${ISSUER_ID}.racha_${biz.id.replace(/-/g, '')}`;
    const objectId = `${ISSUER_ID}.${card.id.replace(/-/g, '')}`;

    await ensureLoyaltyClass(classId, biz);
    const saveUrl = signWalletSaveUrl(classId, objectId, card, biz);

    res.json({ card, saveUrl });
  } catch (err) {
    console.error('Error join:', err);
    res.status(500).json({ error: err.message || 'Error generando pase' });
  }
});

// ---------- 4. QR DE VISITA (CON PIN DE CAJA ANTI-FRAUDE) ----------
app.post('/api/biz/stamp', requireAuth('biz'), async (req, res) => {
  try {
    const { card_id, staff_pin } = req.body;
    const { data: biz } = await supabase
      .from('businesses')
      .select('*')
      .eq('id', req.user.bizId)
      .single();
    if (!biz || biz.staff_pin !== staff_pin) {
      return res.status(403).json({ error: 'PIN de caja incorrecto' });
    }

    const { data: card } = await supabase
      .from('cards')
      .select('*')
      .eq('id', card_id)
      .eq('business_id', biz.id)
      .single();
    if (!card) return res.status(404).json({ error: 'Tarjeta no encontrada' });

    const newStamps = (card.stamps || 0) + 1;
    const tokenUsed = crypto.randomBytes(8).toString('hex');

    await supabase.from('cards').update({ stamps: newStamps }).eq('id', card.id);
    await supabase.from('visits').insert({
      business_id: biz.id,
      card_id: card.id,
      token_used: tokenUsed
    });

    const objectId = `${ISSUER_ID}.${card.id.replace(/-/g, '')}`;
    await patchWalletObject(objectId, {
      loyaltyPoints: { balance: { int: newStamps }, label: 'Sellos' }
    });

    res.json({ ok: true, stamps: newStamps, rewardReady: newStamps >= 10 });
  } catch (err) {
    console.error('Error stamp:', err);
    res.status(500).json({ error: err.message || 'Error sumando sello' });
  }
});

// Canjear premio (resetea a 0)
app.post('/api/biz/redeem', requireAuth('biz'), async (req, res) => {
  try {
    const { card_id } = req.body;
    const { data: card } = await supabase
      .from('cards')
      .update({ stamps: 0 })
      .eq('id', card_id)
      .eq('business_id', req.user.bizId)
      .select()
      .single();
    if (!card) return res.status(404).json({ error: 'Tarjeta no encontrada' });

    const objectId = `${ISSUER_ID}.${card.id.replace(/-/g, '')}`;
    await patchWalletObject(objectId, {
      loyaltyPoints: { balance: { int: 0 }, label: 'Sellos' }
    });
    res.json({ ok: true, stamps: 0 });
  } catch (err) {
    console.error('Error redeem:', err);
    res.status(500).json({ error: err.message || 'Error canjeando premio' });
  }
});

// ---------- 5. PROMOCIONES / NOTIFICACIONES EN WALLET ----------
app.post('/api/biz/promotions', requireAuth('biz'), async (req, res) => {
  try {
    const safeTitle = String(req.body?.title || '').trim();
    const safeBody = String(req.body?.body || '').trim();
    const expiresAt = req.body?.expires_at ? String(req.body.expires_at).trim() : null;

    if (!safeTitle || !safeBody) {
      return res.status(400).json({ error: 'Título y mensaje del anuncio son obligatorios' });
    }

    const { data: promo, error } = await supabase
      .from('promotions')
      .insert({
        business_id: req.user.bizId,
        title: safeTitle,
        body: safeBody,
        expires_at: expiresAt || null
      })
      .select()
      .single();
    if (error) return res.status(500).json({ error: error.message });

    const { data: cards } = await supabase
      .from('cards')
      .select('id')
      .eq('business_id', req.user.bizId);

    const messageObj = {
      header: safeTitle.slice(0, 50),
      body: safeBody.slice(0, 200),
      id: String(promo.id).replace(/[^a-zA-Z0-9._-]/g, '_'),
      messageType: 'TEXT_AND_NOTIFY'
    };

    if (expiresAt && !Number.isNaN(Date.parse(expiresAt))) {
      messageObj.displayInterval = {
        end: { date: new Date(expiresAt).toISOString() }
      };
    }

    let notified = 0;
    const skipped = [];

    for (const c of cards || []) {
      const objectId = `${ISSUER_ID}.${c.id.replace(/-/g, '')}`;
      try {
        await patchWalletObject(objectId, {
          messages: [messageObj]
        });
        notified += 1;
      } catch (err) {
        if (String(err.message || '').includes('404')) {
          skipped.push(c.id);
          continue;
        }
        throw err;
      }
    }

    res.json({ ok: true, promo, notified, skipped });
  } catch (err) {
    console.error('Error promotions:', err);
    res.status(500).json({ error: err.message || 'Error enviando promoción' });
  }
});

// ---------- 6. UBICACIÓN DEL NEGOCIO (GEOFENCING EN WALLET) ----------
app.patch('/api/biz/location', requireAuth('biz'), async (req, res) => {
  try {
    const { lat, lng, radius_meters } = req.body;
    const { data, error } = await supabase
      .from('businesses')
      .update({ lat, lng, radius_meters: radius_meters || 150 })
      .eq('id', req.user.bizId)
      .select()
      .single();
    if (error) return res.status(500).json({ error: error.message });

    const { data: cards } = await supabase
      .from('cards')
      .select('id')
      .eq('business_id', req.user.bizId);

    let updated = 0;
    const skipped = [];

    for (const c of cards || []) {
      const objectId = `${ISSUER_ID}.${c.id.replace(/-/g, '')}`;
      try {
        await patchWalletObject(objectId, {
          locations: [{ latitude: Number(lat), longitude: Number(lng) }]
        });
        updated += 1;
      } catch (err) {
        if (String(err.message || '').includes('404')) {
          skipped.push(c.id);
          continue;
        }
        throw err;
      }
    }
    res.json({ ok: true, business: data, updated, skipped });
  } catch (err) {
    console.error('Error location:', err);
    res.status(500).json({ error: err.message || 'Error actualizando ubicación' });
  }
});

app.listen(process.env.PORT || 3000, () => console.log('Racha API lista'));
