"use client";

import { PrismaClient } from "@prisma/client";

export default function Widget() {
  const db = new PrismaClient();
  return <p>{String(!!db)}</p>;
}
