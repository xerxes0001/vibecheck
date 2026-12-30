import { loadOrders } from "../api";

export function Counter() {
  loadOrders();
  return <button type="button">Orders</button>;
}
