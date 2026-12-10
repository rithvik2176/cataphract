const { Router } = require("express");
const controller = require("../controllers/orders");

const router = Router();
router.get("/orders", controller.list);

module.exports = router;
