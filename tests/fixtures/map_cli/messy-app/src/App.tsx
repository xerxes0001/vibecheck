import { loadOrders } from "./api";

export function App() {
  const orders = loadOrders();
  return <main>{String(orders)}</main>;
}
