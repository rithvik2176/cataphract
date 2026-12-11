const invoices = require("./invoiceStore");

class InvoiceController {
  async search(req, res) {
    res.json(await this.find(req.query.number));
  }

  find(number) {
    return invoices.byNumber(number);
  }
}

module.exports = new InvoiceController();
