const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();
const router = express.Router();

// authz ausente
app.delete('/cuentas/:id', async (req, res) => { res.sendStatus(204); }); // ESPERA omega-negocio-js-authz-ausente
router.put('/cuentas/:id', function (req, res) { res.sendStatus(204); }); // ESPERA omega-negocio-js-authz-ausente

// IDOR
app.get('/cuentas/:id', async (req, res) => {
  const c = await Cuenta.findById(req.params.id); // ESPERA omega-negocio-js-idor
  res.json(c);
});

// mass assignment
app.post('/usuarios', async (req, res) => {
  const u = await Usuario.create(req.body); // ESPERA omega-negocio-js-mass-assignment
  res.json(u);
});
app.put('/perfil', requireAuth, async (req, res) => {
  const u = await Usuario.findOne({ _id: req.user.id });
  Object.assign(u, req.body); // ESPERA omega-negocio-js-mass-assignment
  await u.save();
});
app.patch('/perfil2', requireAuth, async (req, res) => {
  await Usuario.findByIdAndUpdate(req.user.id, req.body); // ESPERA omega-negocio-js-mass-assignment
});

// precio del cliente
app.post('/ordenes', requireAuth, async (req, res) => {
  const o = await Orden.create({ producto: req.body.producto, precio: req.body.precio }); // ESPERA omega-negocio-js-precio-cliente
  const { total } = req.body; // ESPERA omega-negocio-js-precio-cliente
  const cantidad = req.body.cantidad; // ESPERA omega-negocio-js-precio-cliente
  res.json(o);
});

// carrera
app.post('/retirar', requireAuth, async (req, res) => {
  const c = await Cuenta.findOne({ _id: req.user.id });
  if (c.saldo >= req.body.monto) { // ESPERA omega-negocio-js-carrera
    c.saldo -= req.body.monto;
    await c.save();
  }
});

// salto de estado
app.post('/ordenes/:id/estado', requireAuth, async (req, res) => {
  const o = await Orden.findOne({ _id: req.params.id, duenio: req.user.id });
  o.estado = req.body.estado; // ESPERA omega-negocio-js-salto-estado
  await o.save();
});

// JWT
const t1 = jwt.sign({ id: 1 }, 'secreto-fijo-1234'); // ESPERA omega-negocio-js-jwt-secreto-fijo
const t2 = jwt.verify(token, 'secreto-fijo-1234'); // ESPERA omega-negocio-js-jwt-secreto-fijo
const t3 = jwt.sign({ id: 1 }, process.env.JWT, { algorithm: 'none' }); // ESPERA omega-negocio-js-jwt-alg-none
const t4 = jwt.verify(token, process.env.JWT, { algorithms: ['HS256', 'none'] }); // ESPERA omega-negocio-js-jwt-alg-none

// --- SEGURO
app.delete('/seguro/:id', requireAuth, async (req, res) => { res.sendStatus(204); });
router.put('/seguro/:id', requireAuth, requireRole('admin'), function (req, res) { res.sendStatus(204); });
router.use(requireAuth);

app.get('/mis/:id', requireAuth, async (req, res) => {
  const c = await Cuenta.findById(req.params.id);
  if (c.duenio !== req.user.id) return res.sendStatus(403);
  res.json(c);
});
app.get('/mias/:id', requireAuth, async (req, res) => {
  res.json(await Cuenta.findOne({ _id: req.params.id, duenio: req.user.id }));
});

app.post('/usuarios2', async (req, res) => {
  const { nombre, email } = req.body;
  const u = await Usuario.create({ nombre, email });
  res.json(u);
});

app.post('/ordenes2', requireAuth, async (req, res) => {
  const p = await Producto.findById(req.body.productoId);
  const o = await Orden.create({ producto: p.id, precio: p.precio });
  res.json(o);
});

app.post('/retirar2', requireAuth, async (req, res) => {
  await sequelize.transaction(async (t) => {
    const c = await Cuenta.findOne({ where: { id: req.user.id }, transaction: t, lock: true });
    if (c.saldo >= req.body.monto) {
      c.saldo -= req.body.monto;
      await c.save({ transaction: t });
    }
  });
});

app.post('/ordenes/:id/pagar', requireAuth, async (req, res) => {
  const o = await Orden.findOne({ _id: req.params.id, duenio: req.user.id });
  if (o.estado !== 'creada') return res.sendStatus(409);
  o.estado = 'pagada';
  await o.save();
});

const s1 = jwt.sign({ id: 1 }, process.env.JWT_SECRET);
const s2 = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });
