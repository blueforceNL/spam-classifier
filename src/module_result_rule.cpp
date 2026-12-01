#include "module_result_rule.h"

// Serialization function to convert module result rule struct to JSON automatically.
void to_json(nlohmann::json& j, const module_result_rule& r)
{
	j = nlohmann::json{{"number", r.rule_number}, {"description", r.description}, {"score_portion", r.score_portion}};
}
