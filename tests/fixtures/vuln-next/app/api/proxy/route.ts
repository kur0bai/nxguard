import { NextRequest, NextResponse } from "next/server";
import { exec } from "child_process";
import { readFileSync } from "fs";

export async function POST(request: NextRequest) {
  const { url, file, host } = await request.json();
  const res = await fetch(url);
  const data = readFileSync(`/srv/files/${file}`, "utf8");
  exec(`ping -c 1 ${host}`);
  return NextResponse.json({ data, status: res.status });
}
