import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App.js";
import { LanguageProvider } from "./i18n.js";
import "./index.css";

// The course workspace is the primary frontend at "/". The static CLI-style
// console remains available at /terminal.html and is linked from the top bar.
// The old `?legacy=1` entry still renders the same React app, so existing
// links keep working.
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
