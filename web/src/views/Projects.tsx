import { Freshness, StaleBanner } from "@/components/agents/Panel";
import { Activity } from "@/components/projects/Activity";
import { AttentionList, ProjectCards } from "@/components/projects/Cards";
import { GitHub } from "@/components/projects/GitHub";
import { Threads } from "@/components/projects/Threads";
import { PageHeader, Section } from "@/components/widgets";
import { useKey } from "@/lib/agents";

// Project development: local git repos, GitHub, T3 Code threads (the agents' workbench) and per-project agent usage.
// Owner only (the family door answers 404 for every `projects_*` key). Each card reads its own live key; a failing key
// is a labeled gap in its own card. Titles and branch names from GitHub and T3 Code are untrusted plain text.

export function Projects({ onAuthError }: { onAuthError: () => void }) {
  const overview = useKey("projects_overview", onAuthError);
  const attention = useKey("projects_attention", onAuthError);
  const threads = useKey("projects_threads", onAuthError);
  const github = useKey("projects_github", onAuthError);
  const activity = useKey("projects_activity", onAuthError);
  const head = overview.kind === "data" ? overview.data : attention.kind === "data" ? attention.data : null;
  return (
    <>
      <PageHeader title="Projects" subtitle="Your repos and workspaces, with GitHub, T3 Code threads and the agent usage each one drew." actions={<Freshness data={head} />} />
      <StaleBanner data={head} what="the projects" />
      <div className="grid gap-4">
        <AttentionList read={attention} />
        <ProjectCards read={overview} />
      </div>

      <Section title="Agents and GitHub" />
      <div className="grid items-start gap-4 xl:grid-cols-2">
        <Threads read={threads} />
        <GitHub read={github} />
      </div>

      <Section title="Activity" />
      <Activity read={activity} />
    </>
  );
}
