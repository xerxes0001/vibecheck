export async function loadOrders() {
  const response = await fetch("/api/orders");
  return response.json();
}
