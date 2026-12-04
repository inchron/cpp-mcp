/**
 * @file mcp_tool.h
 * @brief Tool definitions and helper functions for MCP
 * 
 * This file provides tool-related functionality and abstractions for the MCP protocol.
 */

#ifndef MCP_TOOL_H
#define MCP_TOOL_H

#include "mcp_message.h"
#include <functional>
#include <string>
#include <vector>
#include <map>
#include <memory>
#include <mutex>
#include <thread>

namespace mcp {

// MCP Tool definition
struct tool {
    std::string name;
    std::string description;
    json parameters_schema;
    json annotations;  // Optional tool annotations (2025-03-26 spec)
    std::string title;  // Optional human-readable name (2025-06-18 spec)
    json output_schema;  // Optional JSON Schema of structuredContent (2025-06-18 spec)
    json meta;  // Optional _meta object (2025-06-18 spec)

    /**
     * @brief Convert to JSON as listed by tools/list
     * @param protocol_version The protocol version negotiated with the client.
     *        Fields introduced after this version are omitted.
     */
    json to_json(const std::string& protocol_version = MCP_VERSION) const {
        json j = {
            {"name", name},
            {"description", description},
            {"inputSchema", parameters_schema}
        };
        if (!annotations.is_null() && !annotations.empty()) {
            j["annotations"] = annotations;
        }
        if (protocol_version_at_least(protocol_version, MCP_VERSION_2025_06_18)) {
            if (!title.empty()) {
                j["title"] = title;
            }
            if (!output_schema.is_null() && !output_schema.empty()) {
                j["outputSchema"] = output_schema;
            }
            if (!meta.is_null() && !meta.empty()) {
                j["_meta"] = meta;
            }
        }
        return j;
    }
};

/**
 * @brief A resource link, a content item of a tool result (2025-06-18 spec)
 *
 * It refers to a resource instead of embedding its contents. For a client that
 * negotiated 2025-03-26, the server converts it into a text item.
 */
struct resource_link {
    std::string uri;
    std::string name;
    std::string description;
    std::string mime_type;

    json to_json() const {
        json j = {
            {"type", "resource_link"},
            {"uri", uri},
            {"name", name}
        };
        if (!description.empty()) {
            j["description"] = description;
        }
        if (!mime_type.empty()) {
            j["mimeType"] = mime_type;
        }
        return j;
    }
};

/**
 * @brief Create a tool result with structured content (2025-06-18 spec)
 *
 * A tool handler may return either an array of content items, or a complete
 * result object as created here. If @a content is empty, the server adds a text
 * item with the serialized @a structured_content for clients that do not read
 * structuredContent. For a client that negotiated 2025-03-26, the server drops
 * structuredContent.
 *
 * @param structured_content JSON object matching the tool's output schema
 * @param content Optional content items
 */
inline json structured_tool_result(const json& structured_content,
                                   const json& content = json::array()) {
    return json{
        {"content", content},
        {"structuredContent", structured_content}
    };
}

/**
 * @class tool_builder
 * @brief Utility class for building tools with a fluent API
 * 
 * The tool_builder class provides a simple way to create tools with
 * a fluent (chain-based) API.
 */
class tool_builder {
public:
    /**
     * @brief Constructor
     * @param name The name of the tool
     */
    explicit tool_builder(const std::string& name);
    
    /**
     * @brief Set the tool description
     * @param description The description
     * @return Reference to this builder
     */
    tool_builder& with_description(const std::string& description);
    
    /**
     * @brief Add a string parameter
     * @param name The parameter name
     * @param description The parameter description
     * @param required Whether the parameter is required
     * @return Reference to this builder
     */
    tool_builder& with_string_param(const std::string& name, 
                                   const std::string& description, 
                                   bool required = true);
    
    /**
     * @brief Add a number parameter
     * @param name The parameter name
     * @param description The parameter description
     * @param required Whether the parameter is required
     * @return Reference to this builder
     */
    tool_builder& with_number_param(const std::string& name, 
                                   const std::string& description, 
                                   bool required = true);
    
    /**
     * @brief Add a boolean parameter
     * @param name The parameter name
     * @param description The parameter description
     * @param required Whether the parameter is required
     * @return Reference to this builder
     */
    tool_builder& with_boolean_param(const std::string& name, 
                                    const std::string& description, 
                                    bool required = true);
    
    /**
     * @brief Add an array parameter
     * @param name The parameter name
     * @param description The parameter description
     * @param item_type The type of the array items ("string", "number", "object", etc.)
     * @param required Whether the parameter is required
     * @return Reference to this builder
     */
    tool_builder& with_array_param(const std::string& name, 
                                  const std::string& description,
                                  const std::string& item_type,
                                  bool required = true);
    
    /**
     * @brief Add an object parameter
     * @param name The parameter name
     * @param description The parameter description
     * @param properties JSON schema for the object properties
     * @param required Whether the parameter is required
     * @return Reference to this builder
     */
    tool_builder& with_object_param(const std::string& name, 
                                   const std::string& description,
                                   const json& properties,
                                   bool required = true);
    
    /**
     * @brief Set tool annotations (2025-03-26 spec)
     * @param annotations JSON object with annotation hints
     * @return Reference to this builder
     */
    tool_builder& with_annotations(const json& annotations);

    /**
     * @brief Set a human-readable title (2025-06-18 spec)
     * @param title The title, e.g. "New Project" for the tool "project_new"
     * @return Reference to this builder
     */
    tool_builder& with_title(const std::string& title);

    /**
     * @brief Set the JSON Schema of the tool's structuredContent (2025-06-18 spec)
     * @param schema JSON Schema of type "object"
     * @return Reference to this builder
     */
    tool_builder& with_output_schema(const json& schema);

    /**
     * @brief Set the _meta object of the tool (2025-06-18 spec)
     * @param meta JSON object
     * @return Reference to this builder
     */
    tool_builder& with_meta(const json& meta);

    /**
     * @brief Build the tool
     * @return The constructed tool
     */
    tool build() const;

private:
    std::string name_;
    std::string description_;
    json parameters_;
    json annotations_;
    std::string title_;
    json output_schema_;
    json meta_;
    std::vector<std::string> required_params_;
    
    // Helper to add a parameter of any type
    tool_builder& add_param(const std::string& name, 
                           const std::string& description, 
                           const std::string& type, 
                           bool required);
};

/**
 * @brief Create a simple tool with a function-based approach
 * @param name Tool name
 * @param description Tool description
 * @param handler Function to handle tool invocations
 * @param parameter_definitions A vector of parameter definitions as {name, description, type, required}
 * @return The created tool
 */
inline tool create_tool(
    const std::string& name,
    const std::string& description,
    const std::vector<std::tuple<std::string, std::string, std::string, bool>>& parameter_definitions) {
    
    tool_builder builder(name);
    builder.with_description(description);
    
    for (const auto& [param_name, param_desc, param_type, required] : parameter_definitions) {
        if (param_type == "string") {
            builder.with_string_param(param_name, param_desc, required);
        } else if (param_type == "number") {
            builder.with_number_param(param_name, param_desc, required);
        } else if (param_type == "boolean") {
            builder.with_boolean_param(param_name, param_desc, required);
        } else if (param_type == "array") {
            builder.with_array_param(param_name, param_desc, "string", required);
        } else if (param_type == "object") {
            builder.with_object_param(param_name, param_desc, json::object(), required);
        }
    }
    
    return builder.build();
}

} // namespace mcp

#endif // MCP_TOOL_H