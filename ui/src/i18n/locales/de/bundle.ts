import deDE from "antd/locale/de_DE";
import "dayjs/locale/de";

import type { LocaleBundle } from "../../localeRegistry";
import actions from "./actions.json";
import common from "./common.json";
import layout from "./layout.json";
import locate from "./locate.json";
import menu from "./menu.json";

export const localeBundle: LocaleBundle = {
    antdLocale: deDE,
    dayjsLocale: "de",
    resources: {
        common,
        menu,
        layout,
        locate,
        actions,
    },
};
