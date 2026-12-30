import { loadOrders } from "./api";
import { Counter } from "./components/Counter";

export function App() {
  return <main><Counter /><span>{String(loadOrders())}</span></main>;
}
