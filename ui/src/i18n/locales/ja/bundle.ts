import jaJP from "antd/locale/ja_JP";
import "dayjs/locale/ja";

import type { LocaleBundle } from "../../localeRegistry";
import actions from "./actions.json";
import common from "./common.json";
import layout from "./layout.json";
import locate from "./locate.json";
import menu from "./menu.json";

export const localeBundle: LocaleBundle = {
    antdLocale: jaJP,
    dayjsLocale: "ja",
    resources: {
        common,
        menu,
        layout,
        locate,
        actions,
    },
};
