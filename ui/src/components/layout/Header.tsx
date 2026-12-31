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
    // `||`: an empty `shortTitle` in branding.json counts as unset.
    const shortTitle = branding.shortTitle || (branding.logoAlt === DEFAULT_LOGO_ALT ? t("header.shortTitle") : branding.logoAlt);

    return (
        <div className="flex min-w-0 items-center h-full">
            <Link
                to="/locate"
                className="flex min-w-0 items-center text-inherit! hover:text-inherit!"
                aria-label={t("header.homeLink", {
                    name: shortTitle === branding.logoAlt ? branding.logoAlt : `${shortTitle} — ${branding.logoAlt}`,
                })}
                data-testid="header-home-link"
            >
                {logoUrl && (
                    // Wide white-label wordmarks scale down instead of pushing the header actions off-screen.
                    <img
                        src={logoUrl}
                        alt={branding.logoAlt}
                        className="h-8 max-w-28 shrink-0 object-contain object-left sm:mr-4 sm:h-16 sm:max-w-48 transition-opacity duration-300 hover:opacity-80"
                    />
                )}
                {/* Long white-label titles truncate: below `lg` to the space left, from `lg` up to a fixed width. */}
                <h1 className="m-0 min-w-0 truncate text-base sm:text-xl font-bold pl-2 sm:pl-10 lg:max-w-56 wide:max-w-md">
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
