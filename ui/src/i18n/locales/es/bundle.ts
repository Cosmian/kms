import esES from "antd/locale/es_ES";
import "dayjs/locale/es";

import type { LocaleBundle } from "../../localeRegistry";
import actions from "./actions.json";
import common from "./common.json";
import layout from "./layout.json";
import locate from "./locate.json";
import menu from "./menu.json";

export const localeBundle: LocaleBundle = {
    antdLocale: esES,
    dayjsLocale: "es",
    resources: {
        common,
        menu,
        layout,
        locate,
        actions,
    },
};
