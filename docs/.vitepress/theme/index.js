import { createInertiaUiTheme } from '@inertiaui/docs-theme'
import { useRoute } from 'vitepress'
import DefaultTheme from 'vitepress/theme'
import { h } from 'vue'

import BetaBanner from './BetaBanner.vue'
import './custom.css'
import '@inertiaui/docs-theme/base.css'

export default createInertiaUiTheme(DefaultTheme, {
    codeGroupStorageKey: 'laravelXssProtectionCodeGroupTab',
    Layout: () => h(DefaultTheme.Layout, null, { 'layout-top': () => h(BetaBanner) }),
    useRoute,
})
