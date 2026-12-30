import { loadUsers } from "./api";

export function App() {
  fetch("/api/users");
  return <main>{String(loadUsers())}</main>;
}
