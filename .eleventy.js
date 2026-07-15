const syntaxHighlight = require("@11ty/eleventy-plugin-syntaxhighlight");
const markdownIt = require("markdown-it");
const markdownItAnchor = require("markdown-it-anchor");
const markdownItAttrs = require("markdown-it-attrs");
const markdownItTaskLists = require("markdown-it-task-lists");
const markdownItKatex = require("markdown-it-katex");
const markdownItFootnote = require("markdown-it-footnote");
const slugify = require("slugify");

module.exports = function (eleventyConfig) {
  // --- Markdown configuration ---------------------------------------------
  const md = markdownIt({
    html: true,
    linkify: true,
    typographer: true,
    breaks: false,
  })
    .use(markdownItAnchor, {
      slugify: (s) =>
        slugify(s, { lower: true, strict: true, remove: /[*+~.()'"!:@]/g }),
      permalink: markdownItAnchor.permalink.headerLink({
        safariReaderFix: true,
      }),
    })
    .use(markdownItAttrs)
    .use(markdownItTaskLists, { enabled: true, label: true })
    .use(markdownItKatex, { throwOnError: false, errorColor: "#cc0000" })
    .use(markdownItFootnote);

  // Wrap tables for horizontal scroll on mobile.
  const defaultTableOpen =
    md.renderer.rules.table_open ||
    function (tokens, idx, options, env, self) {
      return self.renderToken(tokens, idx, options);
    };
  md.renderer.rules.table_open = function (tokens, idx, options, env, self) {
    return (
      '<div class="table-wrap">' +
      defaultTableOpen(tokens, idx, options, env, self)
    );
  };
  const defaultTableClose =
    md.renderer.rules.table_close ||
    function (tokens, idx, options, env, self) {
      return self.renderToken(tokens, idx, options);
    };
  md.renderer.rules.table_close = function (tokens, idx, options, env, self) {
    return defaultTableClose(tokens, idx, options, env, self) + "</div>";
  };

  // Custom fenced-code renderer:
  //  - mermaid blocks → <div class="mermaid">…</div>
  //  - all other languages → run through syntax highlight plugin, then wrap with copy button
  const fenceProxy = md.renderer.rules.fence;
  md.renderer.rules.fence = function (tokens, idx, options, env, self) {
    const token = tokens[idx];
    const info = token.info ? token.info.trim() : "";
    const lang = info.split(/\s+/)[0];
    if (lang === "mermaid") {
      // Defer rendering to mermaid.js on the client.
      const code = token.content;
      return `<div class="mermaid">${md.utils.escapeHtml(code)}</div>`;
    }
    const rendered = fenceProxy(tokens, idx, options, env, self);
    const label = lang ? lang : "code";
    return `<figure class="code-block" data-lang="${md.utils.escapeHtml(
      label
    )}"><button class="copy-btn" type="button" aria-label="Copy code">Copy</button>${rendered}</figure>`;
  };

  eleventyConfig.setLibrary("md", md);

  // Strip the markdown-rendered H1 from inside the article body — the article
  // layout already renders the page title as its own H1, so we avoid emitting
  // two H1s (which CSS-hiding alone wouldn't fix for crawlers).
  eleventyConfig.addTransform("stripDuplicateH1", function (content) {
    if (!this.page.outputPath || !this.page.outputPath.endsWith(".html")) return content;
    return content.replace(
      /(<div class="article-body">)\s*<h1\b[^>]*>[\s\S]*?<\/h1>/i,
      "$1"
    );
  });

  // KaTeX display-math blocks render as a horizontally scrollable
  // `.katex-display` region (overflow-x:auto in the stylesheet). A scrollable
  // region must be keyboard-focusable to satisfy WCAG (axe
  // scrollable-region-focusable), so give it tabindex="0" — the same treatment
  // the syntax-highlight plugin gives <pre> code blocks.
  eleventyConfig.addTransform("a11yKatexDisplay", function (content) {
    if (!this.page.outputPath || !this.page.outputPath.endsWith(".html")) return content;
    return content.replace(
      /<span class="katex-display">/g,
      '<span class="katex-display" tabindex="0" role="math">'
    );
  });

  // --- Plugins ------------------------------------------------------------
  eleventyConfig.addPlugin(syntaxHighlight, {
    preAttributes: { tabindex: 0 },
  });

  // --- Passthrough copies -------------------------------------------------
  eleventyConfig.addPassthroughCopy({ "src/assets": "assets" });
  eleventyConfig.addPassthroughCopy({ "src/static": "/" });

  // --- Collections --------------------------------------------------------
  eleventyConfig.addCollection("contentTree", function (collectionApi) {
    return collectionApi
      .getFilteredByGlob("content/**/index.md")
      .map((item) => {
        const inputPath = item.inputPath.replace(/^\.\//, "");
        const rel = inputPath
          .replace(/^content\//, "")
          .replace(/\/index\.md$/, "");
        const url = "/" + (rel ? rel + "/" : "");
        return {
          url,
          inputPath: item.inputPath,
          data: item.data,
          relPath: rel,
          depth: rel === "" ? 0 : rel.split("/").length,
        };
      });
  });

  // --- Filters ------------------------------------------------------------
  function shortTitle(t) {
    if (!t) return "";
    // Trim at the first colon or em-dash to keep breadcrumbs concise
    let s = String(t).split(":")[0].split("—")[0].split(" - ")[0].trim();
    // Keep page title ≤48 chars so full "<shortTitle> — LogParsing" stays ≤65
    if (s.length > 48) s = s.slice(0, 45).trimEnd() + "…";
    return s;
  }
  eleventyConfig.addFilter("shortTitle", shortTitle);

  eleventyConfig.addFilter("breadcrumbs", function (url, allPages) {
    if (!url || url === "/") return [];
    const parts = url.replace(/^\/+|\/+$/g, "").split("/");
    const crumbs = [];
    let acc = "";
    for (const part of parts) {
      acc += "/" + part;
      const match = allPages.find((p) => p.url === acc + "/");
      const rawTitle = match
        ? match.data.title || match.data.pageTitle
        : part;
      crumbs.push({
        url: acc + "/",
        title: shortTitle(rawTitle) || part,
        exists: !!match,
      });
    }
    return crumbs;
  });

  eleventyConfig.addFilter("siblingsOf", function (page, allPages) {
    if (!page || !page.url) return [];
    const parts = page.url.replace(/^\/+|\/+$/g, "").split("/");
    if (parts.length < 1) return [];
    parts.pop();
    const parentPath = parts.length ? "/" + parts.join("/") + "/" : "/";
    return allPages
      .filter((p) => {
        if (p.url === page.url) return false;
        const ownParts = p.url.replace(/^\/+|\/+$/g, "").split("/");
        if (!ownParts.length) return false;
        ownParts.pop();
        const ownParent = ownParts.length ? "/" + ownParts.join("/") + "/" : "/";
        return ownParent === parentPath;
      })
      .map((p) => ({ url: p.url, title: shortTitle(p.data.title || p.data.pageTitle) }));
  });

  eleventyConfig.addFilter("childrenOfPath", function (relPath, allPages) {
    if (!relPath) return [];
    return allPages
      .filter((p) => {
        if (!p.relPath) return false;
        if (!p.relPath.startsWith(relPath + "/")) return false;
        const rem = p.relPath.slice(relPath.length + 1);
        return rem && !rem.includes("/");
      })
      .map((p) => ({
        url: p.url,
        title: shortTitle(p.data.title || p.data.pageTitle || p.relPath),
        relPath: p.relPath,
      }));
  });

  eleventyConfig.addFilter("childrenOf", function (page, allPages) {
    if (!page || !page.url) return [];
    const base = page.url;
    return allPages
      .filter((p) => {
        if (!p.url.startsWith(base) || p.url === base) return false;
        const remainder = p.url
          .slice(base.length)
          .replace(/^\/+|\/+$/g, "");
        return remainder && remainder.split("/").length === 1;
      })
      .map((p) => ({ url: p.url, title: shortTitle(p.data.title || p.data.pageTitle) }));
  });

  eleventyConfig.addFilter("excerpt", function (content, words) {
    if (!content) return "";
    const stripped = String(content)
      .replace(/<[^>]+>/g, " ")
      .replace(/\s+/g, " ")
      .trim();
    const w = stripped.split(" ");
    const n = words || 32;
    return w.slice(0, n).join(" ") + (w.length > n ? "…" : "");
  });

  eleventyConfig.addFilter("metaDescription", function (content) {
    if (!content) return "";
    const stripped = String(content)
      .replace(/<[^>]+>/g, " ")
      .replace(/\s+/g, " ")
      .trim();
    return stripped.slice(0, 158);
  });

  eleventyConfig.addFilter("absoluteUrl", function (url, base) {
    const root = base || "https://www.logparsing.com";
    if (!url) return root;
    if (/^https?:/i.test(url)) return url;
    return root.replace(/\/$/, "") + url;
  });

  eleventyConfig.addFilter("year", () => new Date().getFullYear());

  return {
    dir: {
      input: ".",
      includes: "src/_includes",
      data: "src/_data",
      output: "_site",
    },
    templateFormats: ["njk", "md", "html", "11ty.js"],
    markdownTemplateEngine: "njk",
    htmlTemplateEngine: "njk",
    pathPrefix: "/",
  };
};
