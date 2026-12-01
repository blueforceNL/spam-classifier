#ifndef MODULE_RESULT_RULE_H
#define MODULE_RESULT_RULE_H

#include <cstdint>
#include <string>
#include <json.hpp>

// Defines a rule triggered to form a final result.
struct module_result_rule
{
	// Rule number if applicable.
	uint32_t rule_number;

	// Description for debug purposes.
	std::string description;

	// Amount of scoring applied to the final score.
	uint32_t score_portion;

	// Default constructor.
	module_result_rule(const uint32_t num, const std::string& description, const uint32_t score_portion)
	{
		this->rule_number = num;
		this->description = description;
		this->score_portion = score_portion;
	};
};

// Serialization function to convert module result rule struct to JSON automatically.
void to_json(nlohmann::json& j, const module_result_rule& p);

#endif
