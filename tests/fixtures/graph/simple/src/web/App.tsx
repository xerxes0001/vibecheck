import { loadItems } from "./api";

export function App() {
  fetch("/api/users");
  fetch("/api/users");
  return <main>{loadItems()}</main>;
}
