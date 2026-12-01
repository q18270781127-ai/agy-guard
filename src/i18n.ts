import { CATASTROPHIC_RULE_IDS, type GuardConfig, type LangSetting } from "./config.js";
import type { GuardMatch } from "./guard/rules.js";

export type ResolvedLang = "en" | "zh";

const RULE_TITLES: Record<string, { en: string; zh: string }> = {
  G001: {
    en: "Catastrophic recursive delete targeting root, home, system, or workspace root",
    zh: "检测到针对根目录、家目录、系统目录或工作区根目录的灾难性递归删除",
  },
  G002: {
    en: "Raw disk formatting or direct block-device write",
    zh: "检测到磁盘格式化或直接写入块设备操作",
  },
  G003: {
    en: "Recursive fork bomb pattern",
    zh: "检测到递归 Fork 炸弹模式",
  },
  G004: {
    en: "Attempt to tamper with or disable SafeLatch runtime protection",
    zh: "检测到试图篡改、禁用或卸载 SafeLatch 安全防护",
  },
  G101: {
    en: "Destructive Git operation that may discard history or uncommitted work",
    zh: "检测到可能丢失提交历史或本地修改的破坏性 Git 操作",
  },
  G102: {
    en: "Remote download piped directly into a shell or evaluator",
    zh: "检测到从网络下载内容并直接送入 Shell 执行",
  },
  G103: {
    en: "Command accesses sensitive credential or guard configuration path",
    zh: "检测到命令访问敏感凭证或护栏配置文件路径",
  },
  G104: {
    en: "Overly permissive recursive chmod (777 / a+rwx)",
    zh: "检测到过度宽松的递归权限修改（chmod 777 / a+rwx）",
  },
  G105: {
    en: "Recursive deletion scoped inside workspace",
    zh: "检测到工作区内的递归删除操作",
  },
  G107: {
    en: "Shell nesting exceeds the guard inspection limit",
    zh: "Shell 命令嵌套超过护栏分析上限",
  },
  G106: {
    en: "File write/edit targets a sensitive file or path outside allowed workspace/artifact roots",
    zh: "检测到文件写入/编辑目标位于敏感路径或工作区允许范围之外",
  },
};

export function resolveLang(setting: LangSetting, env: NodeJS.ProcessEnv = process.env): ResolvedLang {
  if (setting === "en" || setting === "zh") return setting;
  try {
    const intlLocale = Intl.DateTimeFormat().resolvedOptions().locale;
    if (intlLocale.toLowerCase().startsWith("zh")) return "zh";
  } catch {
    // Ignore Intl errors
  }
  const envLocale = (env.LC_ALL || env.LANG || "").toLowerCase();
  if (envLocale.startsWith("zh")) return "zh";
  return "en";
}

export function formatDecisionReason(
  match: GuardMatch,
  config: Pick<GuardConfig, "lang">,
  env: NodeJS.ProcessEnv = process.env,
): string {
  const lang = resolveLang(config.lang, env);
  const title = RULE_TITLES[match.ruleId]?.[lang] ?? match.detail;

  if (CATASTROPHIC_RULE_IDS.has(match.ruleId) || match.ruleId === "G107") {
    return lang === "zh"
      ? `[safelatch][规则 ${match.ruleId}] ${title}（${match.detail}）。`
      : `[safelatch][Rule ${match.ruleId}] ${title} (${match.detail}).`;
  }

  if (lang === "zh") {
    return (
      `[safelatch][规则 ${match.ruleId}] ${title}（${match.detail}）。` +
      `如需放行，可在 .agents/safelatch.json 的 allowRules 中添加 "${match.ruleId}" 或在 allowCommands 中加入白名单前缀。`
    );
  }

  return (
    `[safelatch][Rule ${match.ruleId}] ${title} (${match.detail}). ` +
    `To allow this explicitly, add "${match.ruleId}" to allowRules or a matching prefix to allowCommands in .agents/safelatch.json.`
  );
}

export interface EffectiveDecisionResult {
  decision: "deny" | "force_ask" | "ask" | "allow";
  ruleId: string | null;
  reason: string | null;
}

export function resolveEffectiveDecision(
  match: GuardMatch | null,
  config: Pick<GuardConfig, "mode" | "passDecision" | "lang" | "allowCatastrophicDowngrade">,
  env: NodeJS.ProcessEnv = process.env,
): EffectiveDecisionResult {
  if (!match || config.mode === "off" || config.mode === "monitor") {
    return { decision: config.passDecision, ruleId: null, reason: null };
  }
  const hardDeny = CATASTROPHIC_RULE_IDS.has(match.ruleId) && !config.allowCatastrophicDowngrade;
  const decision = hardDeny ? "deny" : config.mode === "ask-only" ? "force_ask" : match.decision;
  return {
    decision,
    ruleId: match.ruleId,
    reason: formatDecisionReason(match, config, env),
  };
}
