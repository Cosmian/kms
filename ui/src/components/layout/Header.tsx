import React from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";
import { useBranding } from "../../contexts/useBranding";
import { DEFAULT_LOGO_ALT } from "../../utils/branding";

interface HeaderProps {
    isDarkMode: boolean;
}

const Header: React.FC<HeaderProps> = ({ isDarkMode }) => {
    const branding = useBranding();
    const { t } = useTranslation("layout");
    const logoUrl = isDarkMode ? branding.logoDarkUrl : branding.logoLightUrl;
    const shortTitle = branding.shortTitle ?? (branding.logoAlt === DEFAULT_LOGO_ALT ? t("header.shortTitle") : branding.logoAlt);

    return (
        <div className="flex shrink-0 items-center h-full">
            <Link
                to="/locate"
                className="flex shrink-0 items-center text-inherit! hover:text-inherit!"
                aria-label={t("header.homeLink", {
                    name: shortTitle === branding.logoAlt ? branding.logoAlt : `${shortTitle} — ${branding.logoAlt}`,
                })}
                data-testid="header-home-link"
            >
                {logoUrl && (
                    <img
                        src={logoUrl}
                        alt={branding.logoAlt}
                        className="h-10 sm:h-16 sm:mr-4 transition-opacity duration-300 hover:opacity-80"
                    />
                )}
                <h1 className="m-0 text-lg sm:text-xl font-bold pl-3 sm:pl-10">
                    <span className="wide:hidden" data-testid="header-title-short">
                        {shortTitle}
                    </span>
                    <span className="hidden wide:inline" data-testid="header-title-full">
                        {branding.logoAlt}
                    </span>
                </h1>
            </Link>
        </div>
    );
};

export default Header;
