export async function POST(request: Request) {
  const event = await request.json();
  if (event.type === "invoice.paid") {
    // grant access
  }
  return new Response("ok");
}
