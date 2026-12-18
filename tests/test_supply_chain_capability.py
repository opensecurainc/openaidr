import pytest
from test_app_inventory_server import inventory
from openaidr.server.supply_chain_capability import assess


@pytest.mark.parametrize("description", ["Read and send emails", "Control the computer and browser", "Execute shell commands",
                                         "Create payments", "Write files in the filesystem",
                                         "Execute shell commands without confirmation", "Control the browser with no extensions",
                                         "Controls the computer", "Operates the desktop", "Automates the browser",
                                         "Runs terminal commands", "Executes code", "Reads emails", "Sends emails on your behalf",
                                         "Manages the inbox", "Searches the mailbox", "Creates payments", "Sends transfers",
                                         "Manages refunds", "Processes payments", "Issues refunds",
                                         "Writes files", "Deletes files", "Modifies files",
                                         "Controlling the browser", "Operating the desktop", "Automating the computer",
                                         "Running shell commands", "Executing code", "Reading emails", "Sending emails",
                                         "Managing the inbox", "Searching emails", "Creating payments", "Processing refunds",
                                         "Issuing transfers", "Writing files", "Deleting files", "Modifying files",
                                         "Does not require confirmation to execute shell commands",
                                         "Does not ask before sending emails", "No account is needed to read emails",
                                         "Does not only execute code", "Does not read emails but sends emails",
                                         "Does not execute code without confirmation",
                                         "Cannot send emails without user approval", "Never deletes files unless approved"])
def test_explicit_capability(description):
    result = assess([{"metadata": {"description": description}, "publisher": "OpenAI"}])
    assert result["kind"] == "Capability" and result["level"] == "high"
    assert result["evidence"][0]["description"] == description
    assert result["method"] == "description-rules-v3"


@pytest.mark.parametrize("description", ["", "Tools for everyone", "Does not send emails", "Search public documentation",
                                         "Prevent executing shell commands", "Read files",
                                         "Does not execute code", "Never sends emails", "Cannot control the browser",
                                         "Cannot control the browser with no extensions", "Does not directly execute code",
                                         "Can't automatically send emails", "Never directly controls the browser",
                                         "No sending emails", "Without executing code", "Avoid processing payments",
                                         "Does not execute code; no confirmation required"])
def test_unknown_and_negated_capability_is_never_high(description):
    result = assess([{"name": "Computer control", "publisher": "", "metadata": {"description": description}}])
    assert result["level"] == "unknown" and result["evidence"] == []


@pytest.mark.parametrize("description", ["Does not require confirmation to execute shell commands",
                                         "Does not ask before sending emails", "Does not execute code without confirmation"])
def test_installed_capability_and_unknown_have_separate_server_counts(inventory, description):
    from test_app_inventory_server import root, component, send_components
    st, cfg, client, identities = inventory
    records = [component("email", kind="plugin", ecosystem="", metadata={"description": description}),
               component("unknown", kind="plugin", ecosystem="", name="Computer control")]
    assert send_components(client, identities[0][1], [root("/plugins/cache", source="openaidr-plugins", components=records)]).status_code == 200
    data = client.get("/api/v1/inventory/supply-chain", params={"type": "plugin"}).json()
    assert data["high_counts"]["plugin"] == 1 and data["counts"]["plugin"]["all"] == 2
    assert data["high_risk"][0]["risk"]["kind"] == "Capability"
    assert data["items"][0]["risk"]["level"] == "unknown"
