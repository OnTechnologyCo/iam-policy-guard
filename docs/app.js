(() => {
  "use strict";

  const SEVERITY_PENALTY = {
    CRITICAL: 20,
    HIGH: 15,
    MEDIUM: 10,
    LOW: 5,
  };

  const PRIV_ESC_ACTIONS = new Set([
    "iam:passrole",
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:attachuserpolicy",
    "iam:attachrolepolicy",
    "iam:attachgrouppolicy",
    "iam:putuserpolicy",
    "iam:putrolepolicy",
    "iam:putgrouppolicy",
    "iam:updateassumerolepolicy",
    "iam:createaccesskey",
    "iam:createloginprofile",
    "iam:updateloginprofile",
  ]);

  const SENSITIVE_DATA_ACTIONS = new Set([
    "s3:getobject",
    "s3:putobject",
    "kms:decrypt",
    "secretsmanager:getsecretvalue",
    "sts:assumerole",
  ]);

  const HIGH_RISK_SERVICE_WILDCARDS = new Set([
    "*",
    "*:*",
    "iam:*",
    "sts:*",
    "kms:*",
    "s3:*",
    "ec2:*",
    "lambda:*",
    "organizations:*",
  ]);

  const VULNERABLE_SAMPLE = {
    Version: "2008-10-17",
    Statement: [
      {
        Effect: "Allow",
        Principal: "*",
        Action: ["s3:*", "iam:PassRole", "secretsmanager:GetSecretValue"],
        Resource: "*",
      },
      {
        Effect: "Allow",
        NotAction: "iam:DeleteAccountAlias",
        NotResource: "arn:aws:s3:::audit-logs-immutable/*",
      },
    ],
  };

  const HARDENED_SAMPLE = {
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "ReadScopedAppArtifactsOverTLS",
        Effect: "Allow",
        Action: ["s3:GetObject"],
        Resource: "arn:aws:s3:::acme-prod-artifacts/releases/*",
        Condition: {
          Bool: {
            "aws:SecureTransport": "true",
          },
          StringEquals: {
            "aws:PrincipalOrgID": "o-example12345",
          },
        },
      },
      {
        Sid: "DecryptArtifactsViaS3Only",
        Effect: "Allow",
        Action: ["kms:Decrypt"],
        Resource:
          "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
        Condition: {
          StringEquals: {
            "kms:ViaService": "s3.us-east-1.amazonaws.com",
          },
        },
      },
    ],
  };

  function isPlainObject(val) {
    return val !== null && typeof val === "object" && !Array.isArray(val);
  }

  function asList(val) {
    if (val === undefined || val === null) return [];
    return Array.isArray(val) ? val : [val];
  }

  function hasWildcardPrincipal(principal) {
    if (principal === "*") return true;
    if (isPlainObject(principal)) {
      for (const v of Object.values(principal)) {
        for (const item of asList(v)) {
          if (String(item).trim() === "*") return true;
        }
      }
    }
    return false;
  }

  function auditIamPolicy(doc) {
    const findings = [];

    // IAM-001: Policy Version Standard
    const ver = String(doc.Version || "").trim();
    if (ver !== "2012-10-17") {
      findings.push({
        rule_id: "IAM-001",
        severity: "MEDIUM",
        category: "Policy Version Standard",
        message: `Policy Version is '${ver || "missing"}' (expected '2012-10-17').`,
        remediation:
          'Set top-level "Version": "2012-10-17" to enable modern IAM policy variables and semantics.',
      });
    }

    const stmts = asList(doc.Statement).filter(isPlainObject);
    const wildcardActions = new Set();
    let wildcardResources = 0;
    const privEscHits = new Set();
    let publicPrincipals = 0;
    const notBypassHits = [];
    let missingSidCount = 0;
    const unconditionedSensitive = new Set();

    stmts.forEach((stmt, idx) => {
      const sid = String(stmt.Sid || "").trim();
      if (!sid) missingSidCount += 1;

      const effect = String(stmt.Effect || "").trim().toLowerCase();
      if (effect !== "allow") return;

      const actions = asList(stmt.Action)
        .map((a) => String(a).trim())
        .filter(Boolean);
      const resources = asList(stmt.Resource)
        .map((r) => String(r).trim())
        .filter(Boolean);
      const hasCondition =
        isPlainObject(stmt.Condition) && Object.keys(stmt.Condition).length > 0;

      for (const act of actions) {
        const actL = act.toLowerCase();
        if (HIGH_RISK_SERVICE_WILDCARDS.has(actL) || actL.endsWith(":*")) {
          wildcardActions.add(act);
        }
        if (PRIV_ESC_ACTIONS.has(actL)) {
          if (resources.includes("*") || !hasCondition) {
            privEscHits.add(act);
          }
        }
        if (!hasCondition && SENSITIVE_DATA_ACTIONS.has(actL)) {
          unconditionedSensitive.add(act);
        }
      }

      if (resources.includes("*") && !hasCondition) {
        wildcardResources += 1;
      }

      if (hasWildcardPrincipal(stmt.Principal) && !hasCondition) {
        publicPrincipals += 1;
      }

      if (stmt.NotAction !== undefined && stmt.NotAction !== null) {
        notBypassHits.push(`Statement[${idx}].NotAction`);
      }
      if (stmt.NotResource !== undefined && stmt.NotResource !== null) {
        notBypassHits.push(`Statement[${idx}].NotResource`);
      }
    });

    if (wildcardActions.size > 0) {
      findings.push({
        rule_id: "IAM-002",
        severity: "CRITICAL",
        category: "Wildcard Action Admin",
        message: `Allow statement(s) grant overly broad wildcard action(s): ${Array.from(wildcardActions).sort().slice(0, 5).join(", ")}.`,
        remediation:
          "Replace '*' and 'service:*' with explicit least-privilege API actions.",
      });
    }

    if (wildcardResources > 0) {
      findings.push({
        rule_id: "IAM-003",
        severity: "HIGH",
        category: "Wildcard Resource Scope",
        message: `${wildcardResources} Allow statement(s) use 'Resource': '*' without restricting Condition keys.`,
        remediation:
          "Scope Resource to specific ARNs (account/region/prefix) or enforce strict Condition guardrails.",
      });
    }

    if (privEscHits.size > 0) {
      findings.push({
        rule_id: "IAM-004",
        severity: "CRITICAL",
        category: "Privilege Escalation Vector",
        message: `Unconstrained privilege escalation action(s) allowed: ${Array.from(privEscHits).sort().slice(0, 5).join(", ")}.`,
        remediation:
          "Restrict iam:PassRole and IAM mutation actions to specific role ARNs and Condition keys (e.g., iam:PassedToService, permissions boundaries).",
      });
    }

    if (publicPrincipals > 0) {
      findings.push({
        rule_id: "IAM-005",
        severity: "CRITICAL",
        category: "Public Wildcard Principal",
        message: `${publicPrincipals} Allow statement(s) grant Principal '*' without a restricting Condition.`,
        remediation:
          "Specify exact AWS account/role ARNs or add aws:PrincipalOrgID / aws:SourceArn Condition constraints.",
      });
    }

    if (notBypassHits.length > 0) {
      findings.push({
        rule_id: "IAM-006",
        severity: "HIGH",
        category: "NotAction/NotResource Bypass",
        message: `Effect 'Allow' combined with inverted matcher(s): ${notBypassHits.slice(0, 4).join(", ")}.`,
        remediation:
          "Avoid Allow+NotAction/NotResource; use explicit Allow lists paired with Deny guardrails instead.",
      });
    }

    if (stmts.length > 0 && missingSidCount > 0) {
      findings.push({
        rule_id: "IAM-007",
        severity: "MEDIUM",
        category: "Statement Traceability",
        message: `${missingSidCount} statement(s) lack a descriptive 'Sid' identifier.`,
        remediation:
          "Add unique alphanumeric 'Sid' names (e.g., 'ReadAppConfigBucket') to every statement.",
      });
    }

    if (unconditionedSensitive.size > 0) {
      findings.push({
        rule_id: "IAM-008",
        severity: "MEDIUM",
        category: "Missing Condition Guardrails",
        message: `Sensitive action(s) allowed without Condition guardrails: ${Array.from(unconditionedSensitive).sort().slice(0, 5).join(", ")}.`,
        remediation:
          "Add Condition keys such as aws:SecureTransport, aws:PrincipalOrgID, aws:MultiFactorAuthPresent, or kms:ViaService.",
      });
    }

    const penalty = findings.reduce(
      (sum, f) => sum + (SEVERITY_PENALTY[f.severity] || 10),
      0
    );
    const score = Math.max(0, 100 - penalty);
    const hasCritical = findings.some((f) => f.severity === "CRITICAL");
    let grade = "OVER_PRIVILEGED";
    if (score >= 85 && !hasCritical) {
      grade = "LEAST_PRIVILEGE";
    } else if (score >= 50) {
      grade = "NEEDS_HARDENING";
    }

    return {
      version: ver || "unknown",
      statementCount: stmts.length,
      score,
      grade,
      findingCount: findings.length,
      findings,
    };
  }

  const policyInput = document.getElementById("policyInput");
  const metaLine = document.getElementById("metaLine");
  const scoreSummary = document.getElementById("scoreSummary");
  const parseError = document.getElementById("parseError");
  const findingsList = document.getElementById("findingsList");
  const loadVulnerableBtn = document.getElementById("loadVulnerableBtn");
  const loadHardenedBtn = document.getElementById("loadHardenedBtn");
  const fileInput = document.getElementById("fileInput");
  const auditBtn = document.getElementById("auditBtn");

  function clearChildren(el) {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function renderReport(report) {
    metaLine.textContent = `Version ${report.version} · ${report.statementCount} statement(s)`;
    scoreSummary.textContent = `${report.score}/100 (${report.grade}) · ${report.findingCount} finding(s)`;
    scoreSummary.classList.remove("score-pass", "score-warn", "score-fail");
    if (report.grade === "LEAST_PRIVILEGE") {
      scoreSummary.classList.add("score-pass");
    } else if (report.grade === "NEEDS_HARDENING") {
      scoreSummary.classList.add("score-warn");
    } else {
      scoreSummary.classList.add("score-fail");
    }

    clearChildren(findingsList);

    if (report.findings.length === 0) {
      const passCard = document.createElement("div");
      passCard.className = "pass-card";
      passCard.textContent =
        "PASS: IAM policy satisfies all 8 least-privilege & privilege-escalation checks.";
      findingsList.appendChild(passCard);
      return;
    }

    for (const f of report.findings) {
      const card = document.createElement("article");
      card.className = `finding-card sev-${f.severity}`;

      const top = document.createElement("div");
      top.className = "finding-top";

      const tag = document.createElement("span");
      tag.className = "sev-tag";
      tag.textContent = f.severity;

      const title = document.createElement("span");
      title.textContent = `${f.rule_id} · ${f.category}`;

      top.appendChild(tag);
      top.appendChild(title);

      const msg = document.createElement("div");
      msg.className = "finding-msg";
      msg.textContent = f.message;

      const fix = document.createElement("div");
      fix.className = "finding-fix";
      fix.textContent = `Remediation: ${f.remediation}`;

      card.appendChild(top);
      card.appendChild(msg);
      card.appendChild(fix);
      findingsList.appendChild(card);
    }
  }

  function runAudit() {
    parseError.hidden = true;
    parseError.textContent = "";
    try {
      const parsed = JSON.parse(policyInput.value);
      if (!isPlainObject(parsed)) {
        throw new Error("Root IAM policy must be a JSON object.");
      }
      const report = auditIamPolicy(parsed);
      renderReport(report);
    } catch (err) {
      parseError.hidden = false;
      parseError.textContent = `JSON Parse Error: ${err.message}`;
      clearChildren(findingsList);
      scoreSummary.textContent = "Invalid JSON";
      scoreSummary.classList.remove("score-pass", "score-warn");
      scoreSummary.classList.add("score-fail");
    }
  }

  loadVulnerableBtn.addEventListener("click", () => {
    policyInput.value = JSON.stringify(VULNERABLE_SAMPLE, null, 2);
    runAudit();
  });

  loadHardenedBtn.addEventListener("click", () => {
    policyInput.value = JSON.stringify(HARDENED_SAMPLE, null, 2);
    runAudit();
  });

  auditBtn.addEventListener("click", runAudit);

  fileInput.addEventListener("change", (ev) => {
    const file = ev.target.files && ev.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      policyInput.value = String(reader.result || "");
      runAudit();
    };
    reader.readAsText(file);
  });

  // Pre-load vulnerable sample on initial page load
  policyInput.value = JSON.stringify(VULNERABLE_SAMPLE, null, 2);
  runAudit();
})();
