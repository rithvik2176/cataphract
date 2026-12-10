const Koa = require("koa");
const Router = require("@koa/router");
const knex = require("./db");
const { requireLogin } = require("./auth");

const app = new Koa();
const router = new Router();

router.get("/reports", requireLogin, async (ctx) => {
  const month = ctx.query.month;
  // SI-EXPECT sqli exploit=possible
  ctx.body = await knex.raw("SELECT * FROM reports WHERE month = '" + month + "'");
});

app.use(router.routes());
module.exports = app;
