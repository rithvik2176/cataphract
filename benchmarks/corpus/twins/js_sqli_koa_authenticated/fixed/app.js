const Koa = require("koa");
const Router = require("@koa/router");
const knex = require("./db");
const { requireLogin } = require("./auth");

const app = new Koa();
const router = new Router();

router.get("/reports", requireLogin, async (ctx) => {
  const month = ctx.query.month;
  ctx.body = await knex("reports").where({ month });
});

app.use(router.routes());
module.exports = app;
