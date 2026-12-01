<script setup>
import { withBase } from 'vitepress'
</script>

<template>
    <div class="beta-banner" role="note">
        <strong>Beta</strong>
        <span>Laravel Rust support is in beta.<span class="detail"> Its API may change in any 0.x release.</span></span>
        <a :href="withBase('/requirements#beta')">Read more</a>
    </div>
</template>

<style scoped>
.beta-banner {
    position: fixed;
    top: 0;
    right: 0;
    left: 0;
    z-index: calc(var(--vp-z-index-nav) + 1);
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 0.5rem;
    height: var(--vp-layout-top-height);
    padding: 0 1rem;
    overflow: hidden;
    font-size: 0.8125rem;
    line-height: 1.25;
    color: var(--vp-c-warning-1);
    /* The soft warning color is translucent, so it's layered over the page background to stay opaque. */
    background: linear-gradient(var(--vp-c-warning-soft), var(--vp-c-warning-soft)), var(--vp-c-bg);
    border-bottom: 1px solid var(--vp-c-divider);
}

.beta-banner strong {
    padding: 0.0625rem 0.375rem;
    font-size: 0.6875rem;
    letter-spacing: 0.04em;
    text-transform: uppercase;
    border: 1px solid currentColor;
    border-radius: 0.25rem;
}

.beta-banner a {
    font-weight: 600;
    text-decoration: underline;
    text-underline-offset: 2px;
    white-space: nowrap;
}

@media (max-width: 639px) {
    .beta-banner .detail {
        display: none;
    }
}
</style>
