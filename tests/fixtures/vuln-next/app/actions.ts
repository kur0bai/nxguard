"use server";

import { prisma } from "@/lib/db";
import { redirect } from "next/navigation";

export async function deleteUser(formData: FormData) {
  const id = formData.get("id");
  await prisma.user.delete({ where: { id: String(id) } });
}

export async function searchUsers(formData: FormData) {
  const q = formData.get("q");
  return prisma.$queryRawUnsafe(`SELECT * FROM users WHERE name = '${q}'`);
}

export async function goTo(formData: FormData) {
  const next = formData.get("next");
  redirect(next as string);
}

// public on purpose: name matches the login heuristic
export async function login(formData: FormData) {
  return formData.get("email");
}
