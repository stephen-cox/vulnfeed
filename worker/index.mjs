// Starts the feed workflow on time. GitHub's own schedule skips most of its runs, but
// runs that are asked for start within seconds.
export default {
  async scheduled(_controller, env) {
    const response = await fetch(
      `https://api.github.com/repos/${env.GITHUB_REPO}/actions/workflows/update-feed.yml/dispatches`,
      {
        method: "POST",
        headers: {
          Accept: "application/vnd.github+json",
          Authorization: `Bearer ${env.GITHUB_TOKEN}`,
          // GitHub refuses requests without one, and Workers do not add their own.
          "User-Agent": "vulnfeed-cron",
        },
        body: JSON.stringify({ ref: "main" }),
      },
    );
    // Without this, Cloudflare would record a refused request as a successful run.
    if (!response.ok) {
      throw new Error(`GitHub returned ${response.status}: ${await response.text()}`);
    }
  },
};
