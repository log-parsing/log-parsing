module.exports = {
  url: "https://www.logparsing.com",
  name: "LogParsing.com",
  shortName: "LogParsing",
  title: "Cybersecurity SOC Log Parsing & Alert Correlation Automation",
  description:
    "Reliable log ingestion, threat-intel correlation, MITRE ATT&CK mapping, false-positive reduction, SOAR automation, and compliance-ready audit trails for modern SOCs.",
  themeColor: "#2563eb",
  backgroundColor: "#f6f8fc",
  author: "Log Parsing",
  github: "https://github.com/log-parsing",
  locale: "en_US",
  sections: [
    {
      slug: "log-ingestion-parsing-workflows",
      title: "Log Ingestion & Parsing Workflows",
      summary:
        "Stage-gate pipelines for Syslog/JSON/CSV ingestion with schema validation, async batching, and error categorization.",
      icon: "pipeline",
      accent: "#0ea5e9",
    },
    {
      slug: "soc-log-architecture-taxonomy",
      title: "SOC Log Architecture & Taxonomy",
      summary:
        "Deterministic taxonomies, syslog RFC discipline, JSON normalization, and threat-intel feed mapping.",
      icon: "architecture",
      accent: "#7c3aed",
    },
    {
      slug: "alert-correlation-rule-engines",
      title: "Alert Correlation & Rule Engines",
      summary:
        "Stateful correlation, MITRE ATT&CK integration, dynamic severity scoring, and threshold tuning.",
      icon: "correlation",
      accent: "#16a34a",
    },
    {
      slug: "soar-playbook-automation",
      title: "SOAR Playbook & Response Automation",
      summary:
        "Playbook orchestration, severity-aware alert routing, automated ticketing, and case enrichment for closed-loop SOC response.",
      icon: "shield",
      accent: "#ea580c",
    },
  ],
};
