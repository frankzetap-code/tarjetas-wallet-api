import express from 'express';
import cors from 'cors';
import jwt from 'jsonwebtoken';

const app = express();
app.use(cors());
app.use(express.json());

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_KEY = process.env.SUPABASE_KEY;
const ISSUER_ID = process.env.GOOGLE_ISSUER_ID;
const CLIENT_EMAIL = process.env.GOOGLE_CLIENT_EMAIL;
const PRIVATE_KEY = (process.env.GOOGLE_PRIVATE_KEY || '').replace(/\\n/g, '\n');

function cleanId(str) {
  return String(str).replace(/[^a-zA-Z0-9._-]/g, '_');
}

app.get('/api/google-wallet/:serial', async (req, res) => {
  try {
    const serial = req.params.serial;

    const custRes = await fetch(
      `${SUPABASE_URL}/rest/v1/customers?pass_serial=eq.${encodeURIComponent(serial)}&select=*`,
      { headers: { apikey: SUPABASE_KEY, Authorization: `Bearer ${SUPABASE_KEY}` } }
    );
    const customers = await custRes.json();
    const customer = customers?.[0];
    if (!customer) return res.status(404).json({ error: 'Tarjeta no encontrada' });

    const bizRes = await fetch(
      `${SUPABASE_URL}/rest/v1/businesses?id=eq.${encodeURIComponent(customer.business_id)}&select=*`,
      { headers: { apikey: SUPABASE_KEY, Authorization: `Bearer ${SUPABASE_KEY}` } }
    );
    const businesses = await bizRes.json();
    const business = businesses?.[0] || {
      name: 'Negocio',
      stamps_required: 10,
      reward_text: '1 Producto Gratis',
      bg_color: '#111827'
    };

    const classId = `${ISSUER_ID}.${cleanId(business.id)}`;
    const objectId = `${ISSUER_ID}.${cleanId(customer.pass_serial)}`;

    const payload = {
      iss: CLIENT_EMAIL,
      aud: 'google',
      typ: 'savetowallet',
      origins: [],
      payload: {
        loyaltyClasses: [
          {
            id: classId,
            issuerName: business.name,
            programName: `Lealtad · ${business.name}`,
            reviewStatus: 'UNDER_REVIEW',
            hexBackgroundColor: business.bg_color || '#111827',
            rewardsTierLabel: 'Meta',
            rewardsTier: `${business.stamps_required || 10} sellos = ${business.reward_text || 'Premio'}`
          }
        ],
        loyaltyObjects: [
          {
            id: objectId,
            classId,
            state: 'ACTIVE',
            accountId: customer.pass_serial,
            accountName: customer.full_name,
            loyaltyPoints: {
              label: 'Sellos',
              balance: { int: Number(customer.current_stamps || 0) }
            },
            barcode: {
              type: 'QR_CODE',
              value: customer.pass_serial
            }
          }
        ]
      }
    };

    const token = jwt.sign(payload, PRIVATE_KEY, { algorithm: 'RS256' });
    res.json({
      saveUrl: `https://pay.google.com/gp/v/save/${token}`
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Wallet API lista en puerto ${PORT}`));
