import { findOrders } from "../services/orders";

export async function list(req, res) {
  const rows = await findOrders(req.query.customer);
  res.json(rows);
}
