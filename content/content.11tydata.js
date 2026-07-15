const fs = require("fs");

function readMd(inputPath) {
  try {
    return fs.readFileSync(inputPath, "utf-8");
  } catch (e) {
    return "";
  }
}

function extractFirstHeading(inputPath) {
  const txt = readMd(inputPath);
  const m = txt.match(/^#\s+(.+?)\s*$/m);
  return m ? m[1].trim() : null;
}

function extractFirstParagraph(inputPath) {
  const txt = readMd(inputPath);
  // Skip front matter, headings, and find first non-empty paragraph.
  const lines = txt.split(/\r?\n/);
  let buf = [];
  let started = false;
  for (const line of lines) {
    if (/^\s*#/.test(line)) {
      if (started && buf.length) break;
      continue;
    }
    if (/^\s*```/.test(line)) {
      if (started && buf.length) break;
      continue;
    }
    if (!line.trim()) {
      if (started && buf.length) break;
      continue;
    }
    buf.push(line.trim());
    started = true;
  }
  const para = buf.join(" ");
  return para
    .replace(/!\[[^\]]*\]\([^)]*\)/g, "")
    .replace(/\[([^\]]+)\]\([^)]*\)/g, "$1")
    .replace(/[*_`>]/g, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 158);
}

module.exports = {
  layout: "layouts/article.njk",
  tags: ["contentPage"],
  eleventyComputed: {
    pageTitle: (data) => {
      if (data.pageTitle) return data.pageTitle;
      if (data.title) return data.title;
      return extractFirstHeading(data.page.inputPath) || data.page.fileSlug;
    },
    title: (data) => {
      if (data.title) return data.title;
      return extractFirstHeading(data.page.inputPath) || data.page.fileSlug;
    },
    description: (data) => {
      if (data.description) return data.description;
      return extractFirstParagraph(data.page.inputPath);
    },
  },
  permalink: (data) => {
    // content/foo/bar/index.md  ->  /foo/bar/
    const rel = data.page.inputPath
      .replace(/^.*?content\//, "")
      .replace(/\/index\.md$/, "")
      .replace(/^\/+/, "");
    return rel ? `/${rel}/` : "/";
  },
};
