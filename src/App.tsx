import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import "./App.css";

type AppInfo = {
  name: string;
  version: string;
  license: string;
  arch: string;
  os: string;
};

const modules = [
  { name: "WiFi", detail: "monitor, capture, deauth, WPS", state: "M3" },
  { name: "Local network", detail: "discovery, evidence, dispatch", state: "M2" },
  { name: "Nmap", detail: "profiles, live output, export", state: "M1" },
  { name: "Nuclei", detail: "targets, findings, severity", state: "M2" },
  { name: "CVE pack", detail: "safe/intrusive/destructive variants", state: "M2" },
  { name: "Lab", detail: "disposable targets, guided and free play", state: "M4B" },
  { name: "Metasploit", detail: "raw console, presets, sessions", state: "M4" },
  { name: "BLE", detail: "Fast Pair / WhisperPair", state: "M5" },
];

function App() {
  const [info, setInfo] = useState<AppInfo | null>(null);
  const [error, setError] = useState("");

  async function check() {
    try {
      setError("");
      setInfo(await invoke<AppInfo>("app_info"));
    } catch (cause) {
      setError(String(cause));
    }
  }

  return (
    <main className="app">
      <aside className="drawer">
        <div className="brand">
          <span className="brand-mark">C</span>
          <div>
            <strong>Crucible</strong>
            <small>security workbench</small>
          </div>
        </div>
        <nav>
          <span className="nav-active">Dashboard</span>
          <span>Terminal</span>
          <span>WiFi</span>
          <span>Lab</span>
          <span>Metasploit</span>
          <span>Local network</span>
          <span>Nmap</span>
          <span>Nuclei</span>
          <span>CVE pack</span>
          <span>BLE</span>
          <span>Toolchain</span>
          <span>Settings</span>
        </nav>
        <p className="drawer-note">Authorized testing only</p>
      </aside>
      <section className="content">
        <header className="hero">
          <div>
            <p className="eyebrow">Native Linux workbench · scaffold</p>
            <h1>Crucible</h1>
            <p className="lede">
              Native tools, an isolated attack adapter, BLE/WhisperPair, a
              disposable lab, and a CVE pack with Safety Mode.
            </p>
          </div>
          <button onClick={check}>Check backend</button>
        </header>
        {info ? (
          <section className="info">
            <strong>{info.name}</strong>
            <span>v{info.version}</span>
            <span>{info.os}/{info.arch}</span>
            <span>{info.license}</span>
          </section>
        ) : null}
        {error ? <p className="error">{error}</p> : null}
        <div className="grid">
          {modules.map((module) => (
            <article className="card" key={module.name}>
              <div className="card-head">
                <h2>{module.name}</h2>
                <span className="pill">{module.state}</span>
              </div>
              <p>{module.detail}</p>
            </article>
          ))}
        </div>
      </section>
    </main>
  );
}

export default App;
