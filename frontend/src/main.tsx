import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App.js";
import { LanguageProvider } from "./i18n.js";
import "./index.css";

// Default view is the static CLI terminal console (/terminal.html).
// The legacy React console stays reachable at /?legacy=1.
const params = new URLSearchParams(window.location.search);
const isRootPath = window.location.pathname === "/" || window.location.pathname === "/index.html";
if (isRootPath && !params.has("legacy")) {
  window.location.replace("/terminal.html" + window.location.search);
} else {
  const rootElement = document.getElementById("root");
  if (rootElement) {
    ReactDOM.createRoot(rootElement).render(
      <React.StrictMode>
        <LanguageProvider>
          <App />
        </LanguageProvider>
      </React.StrictMode>
    );
  }
}
