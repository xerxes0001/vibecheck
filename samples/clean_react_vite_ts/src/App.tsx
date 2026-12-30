import { Counter } from "./components/Counter";
import { useLocalStorage } from "./hooks/useLocalStorage";

const apiBase = import.meta.env.VITE_API_URL ?? "/api";

export default function App() {
  const [name, setName] = useLocalStorage("clean-react-vite-name", "world");

  return (
    <main className="app">
      <h1>Hello, {name}</h1>
      <label>
        Name
        <input
          value={name}
          onChange={(event) => setName(event.target.value)}
          placeholder="Type your name"
        />
      </label>
      <Counter label={`Clicks for ${apiBase}`} />
    </main>
  );
}
