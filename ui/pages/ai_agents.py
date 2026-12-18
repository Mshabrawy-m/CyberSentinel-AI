from ui.components.recorded_agents import render_recorded_agent_samples
from ui.pages._shell import render_page

render_page(
    "AI Agents",
    "Request optional analysis grounded in imported evidence.",
    "No analysis run exists. Select an evidence-backed finding or alert before "
    "requesting an AI review.",
)
render_recorded_agent_samples()
