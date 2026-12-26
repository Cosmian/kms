import { Navigate, Outlet, useOutletContext } from "react-router-dom";
import type { UiFeature } from "../../utils/uiConfig";
import type { LayoutOutletContext } from "./NonFipsRoute";

export default function FeatureRoute({ feature }: { feature: UiFeature }) {
    const context = useOutletContext<LayoutOutletContext>();
    // A bare <Outlet /> would hide the layout context from the pages below.
    return context.features?.[feature] === false ? <Navigate to="/locate" replace /> : <Outlet context={context} />;
}
