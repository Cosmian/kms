import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App.tsx";
import { BrandingProvider } from "./contexts/BrandingProvider";
import { initActiveLocale } from "./i18n";
import { applyBrandingToDocument, loadBranding } from "./utils/branding";
import "./styles.css";

async function bootstrap() {
    const [branding] = await Promise.all([loadBranding(), initActiveLocale()]);
    applyBrandingToDocument(branding);

    createRoot(document.getElementById("root")!).render(
        <StrictMode>
            <BrandingProvider branding={branding}>
                <App />
            </BrandingProvider>
        </StrictMode>,
    );
}

bootstrap();
