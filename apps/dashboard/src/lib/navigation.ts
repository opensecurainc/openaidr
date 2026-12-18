import {
  Activity,
  Archive,
  BookOpen,
  CircleDollarSign,
  Cable,
  Cpu,
  FileSearch,
  Gauge,
  History,
  LayoutDashboard,
  Monitor,
  PackageSearch,
  PlusCircle,
  Radio,
  ScanSearch,
  Settings,
  ShieldCheck,
  SlidersHorizontal,
  UserRoundSearch,
  Users,
  type LucideIcon,
} from "lucide-react";

export const SECURITY_CASES_PATH = "/security-cases";
export const SECURITY_FINDINGS_PATH = `${SECURITY_CASES_PATH}/findings`;

export type NavigationPage = {
  path: string;
  title: string;
  navTitle?: string;
  description: string;
  icon: LucideIcon;
  /** Show the telemetry range and service filters, refresh, and status. */
  telemetryFilters?: boolean;
  /**
   * Show only the telemetry connection status and failure notice: for pages
   * that read telemetry (such as device status) without filtering it.
   */
  telemetryStatus?: boolean;
  /** The page renders its own `h1` and description, so the shell omits its heading block. */
  ownHeading?: boolean;
};

export type NavigationGroup = {
  title: string;
  pages: readonly NavigationPage[];
};

/** Shared source of truth for desktop/mobile navigation and page headings. */
export const navigation = [
  {
    title: "Overview",
    pages: [
      {
        path: "/",
        title: "Overview",
        description:
          "AI activity, risk, and coverage in one place.",
        icon: LayoutDashboard,
      },
    ],
  },
  {
    title: "AI Asset Management",
    pages: [
      {
        path: "/ai-inventory",
        title: "AI Apps",
        description:
          "AI tools found on your computers.",
        icon: Cpu,
      },
      {
        path: "/ai-supply-chain",
        title: "AI Supply Chain",
        description:
          "Review reported packages, MCP servers, plugins, and scan coverage.",
        icon: PackageSearch,
      },
      {
        path: "/ai-skills",
        title: "AI Skills",
        description:
          "Review the instructions and scripts installed for your AI agents.",
        icon: BookOpen,
      },
    ],
  },
  {
    title: "Gateways",
    pages: [
      {
        path: "/gateways/overview",
        title: "Gateway Overview",
        navTitle: "Overview",
        description: "Connect gateways, manage instances, and review coverage and request health.",
        icon: LayoutDashboard,
      },
    ],
  },
  {
    title: "Detection and Response",
    pages: [
      {
        path: SECURITY_CASES_PATH,
        title: "Security Cases",
        description: "Review flagged agent activity, investigations, and analyst decisions.",
        icon: UserRoundSearch,
      },
      {
        path: "/evidence",
        title: "Evidence Search",
        description:
          "Find agent activity by user, device, and date.",
        icon: FileSearch,
      },
    ],
  },
  {
    title: "Real-time Guardrail",
    pages: [
      {
        path: "/guardrail/live",
        title: "Live Guardrail",
        description:
          "Inspect endpoint and gateway activity, policy decisions, and Guardrail assessments.",
        icon: Radio,
        telemetryStatus: true,
      },
      {
        path: "/guardrail/history",
        title: "Guardrail History",
        description:
          "Review endpoint and gateway checks, policy decisions, latency, and reported outcomes.",
        icon: History,
      },
      {
        path: "/guardrail/configuration",
        title: "Guardrail Configuration",
        description:
          "Manage the saved hook mode and review the backend policy rules.",
        icon: SlidersHorizontal,
      },
      {
        path: "/company-knowledge",
        title: "Company Policy and Knowledge",
        description:
          "Tell Guardrail what to protect and give it the context to assess agent activity.",
        icon: BookOpen,
      },
    ],
  },
  {
    title: "Cost Management",
    pages: [
      {
        path: "/costs/agents",
        title: "AI Agent Costs",
        description: "Rolling cost estimates for agent requests reported to this workspace. Select a device to see its reported usage.",
        icon: CircleDollarSign,
      },
      {
        path: "/costs/openaidr",
        title: "Credits & Usage",
        description:
          "Track your credit balance and usage by feature.",
        icon: Gauge,
      },
    ],
  },
  {
    title: "Administration",
    pages: [
      {
        path: "/administration/app",
        title: "App Health",
        description:
          "Review app connectivity, health, and telemetry across enrolled devices.",
        icon: Monitor,
        telemetryFilters: true,
      },
      {
        path: "/administration/server",
        title: "Server Health",
        description: "Review backend service status and processing health.",
        icon: Activity,
      },
      {
        path: "/administration/enrollment",
        title: "App Enrollment",
        description: "Create and manage enrollment tokens to connect devices to OpenAIDR.",
        icon: PlusCircle,
      },
      {
        path: "/administration/integrations",
        title: "Integrations",
        description: "Connect services to deliver alerts and reports to your team.",
        icon: Cable,
      },
      {
        path: "/audit-logs",
        title: "Audit Logs",
        description: "Review administrative changes and recorded user actions.",
        icon: Archive,
      },
      {
        path: "/administration/users",
        title: "Users and Roles",
        description: "Review organization members, roles, and account status.",
        icon: Users,
      },
      {
        path: "/administration/settings",
        title: "Settings",
        description: "Review organization settings and telemetry retention.",
        icon: Settings,
      },
    ],
  },
] as const satisfies readonly NavigationGroup[];

export type PagePath = (typeof navigation)[number]["pages"][number]["path"];

export function findNavigationPage(pathname: string):
  | {
      group: string;
      page: NavigationPage;
    }
  | undefined {
  const path = pathname.replace(/\/$/, "") || "/";
  if (/^\/gateways\/instances\/[^/]+$/.test(path)) {
    return { group: "Gateways", page: {
      path, title: "Gateway Instance", description: "Review reported coverage, configuration, and connection setup.", icon: Cable,
    } };
  }
  if (/^\/gateways\/requests\/[^/]+$/.test(path)) {
    return { group: "Gateways", page: {
      path, title: "Gateway Request", description: "Review the evaluated decision, returned decision, and reported outcome.", icon: FileSearch,
    } };
  }
  if (path === "/detection-rules") {
    return {
      group: "Detection and Response",
      page: {
        path,
        title: "Detection Rules",
        description: "Review configured detection rules and recent finding counts.",
        icon: ScanSearch,
      },
    };
  }
  if (path === "/security-posture") {
    return {
      group: "Detection and Response",
      page: {
        path,
        title: "Security Posture",
        description: "Review prevention policy and security coverage limitations.",
        icon: ShieldCheck,
      },
    };
  }
  if (path === "/ai-skills/preview") {
    return {
      group: "AI Asset Management",
      page: {
        path,
        title: "AI Skills preview",
        description: "Proposed AI Skills layout with illustrative sample data.",
        icon: BookOpen,
      },
    };
  }
  if (path === "/company-knowledge/preview/policy") {
    return {
      group: "Real-time Guardrail",
      page: {
        path,
        title: "Company Policy preview",
        description: "Proposed Company Policy layout with illustrative sample data.",
        icon: BookOpen,
      },
    };
  }
  if (path === "/company-knowledge/preview/guardrails") {
    return {
      group: "Real-time Guardrail",
      page: {
        path,
        title: "Guardrail Configuration preview",
        description: "Proposed Guardrail Configuration layout with illustrative sample data.",
        icon: BookOpen,
      },
    };
  }
  if (path === SECURITY_FINDINGS_PATH) {
    return {
      group: "Detection and Response",
      page: {
        path,
        title: "User findings",
        description: "Investigate reported user activity across incident reports and policy findings.",
        icon: UserRoundSearch,
      },
    };
  }
  if (path.startsWith(`${SECURITY_CASES_PATH}/`) && path !== SECURITY_FINDINGS_PATH && !path.slice(SECURITY_CASES_PATH.length + 1).includes("/")) {
    return { group: "Detection and Response", page: {
      path, title: "Security case", description: "See what happened, what to do next, and record your decision.", icon: FileSearch, ownHeading: true,
    } };
  }
  if (/^\/detections\/reports\/[0-9a-f-]+$/i.test(path)) {
    return { group: "Detection and Response", page: {
      path, title: "Investigation report", description: "Review the conclusion, evidence, scope, and recommended response.", icon: FileSearch,
    } };
  }
  // Detail routes use shared shell metadata without adding a session-index link.
  if (/^\/sessions\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(path)) {
    return {
      group: "Detection and Response",
      page: {
        path,
        title: "Session",
        description: "Review stored risk, policy decisions, and retained investigation evidence.",
        icon: FileSearch,
      },
    };
  }
  for (const group of navigation) {
    const page = group.pages.find(
      (candidate) =>
        path === candidate.path ||
        (candidate.path !== "/" && path.startsWith(`${candidate.path}/`)),
    );
    if (page) return { group: group.title, page };
  }
}
