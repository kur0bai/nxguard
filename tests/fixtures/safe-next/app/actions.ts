"use server";

import { z } from "zod";
import { auth } from "@/lib/auth";
import { prisma } from "@/lib/db";
import { redirect } from "next/navigation";

const Schema = z.object({ id: z.string().uuid() });

export async function deleteUser(formData: FormData) {
  const session = await auth();
  if (!session?.user.isAdmin) throw new Error("forbidden");
  const { id } = Schema.parse({ id: formData.get("id") });
  await prisma.user.delete({ where: { id } });
  redirect("/admin/users");
}
