const router = require("express").Router();
const controller = require("../invoiceController");

router.get("/invoices", controller.search.bind(controller));

module.exports = router;
