import zhCN from "antd/locale/zh_CN";
import "dayjs/locale/zh-cn";

import type { LocaleBundle } from "../../localeRegistry";
import actions from "./actions.json";
import common from "./common.json";
import layout from "./layout.json";
import locate from "./locate.json";
import menu from "./menu.json";

export const localeBundle: LocaleBundle = {
    antdLocale: zhCN,
    dayjsLocale: "zh-cn",
    resources: {
        common,
        menu,
        layout,
        locate,
        actions,
    },
};
