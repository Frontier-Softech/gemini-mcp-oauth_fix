app_name = "mcp_oauth_fix"
app_title = "MCP OAuth Fix"
app_publisher = "Frontier Softech"
app_description = "Fix Frappe v16 OAuth for MCP connectors (Gemini)"
app_email = "info@frontiersoftech.com"
app_license = "mit"
required_apps = ["frappe"]

# importing the module applies the patch; hook guarantees import in every worker
before_request = ["mcp_oauth_fix.oauth_patch.apply"]
after_request = ["mcp_oauth_fix.oauth_patch.fix_resource_metadata"]
