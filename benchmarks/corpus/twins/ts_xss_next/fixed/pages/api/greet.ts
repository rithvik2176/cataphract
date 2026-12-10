import type { NextApiRequest, NextApiResponse } from "next";

export default function handler(req: NextApiRequest, res: NextApiResponse) {
  const name = String(req.query.name ?? "guest");
  res.status(200).json({ greeting: `Hello ${name}` });
}
