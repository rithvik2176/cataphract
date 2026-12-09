import type { NextApiRequest, NextApiResponse } from "next";

export default function handler(req: NextApiRequest, res: NextApiResponse) {
  const name = String(req.query.name ?? "guest");
  res.setHeader("Content-Type", "text/html");
  // SI-EXPECT xss exploit=likely
  res.send(`<p>Hello ${name}</p>`);
}
