#ifndef MODULE_RESULT_H
#define MODULE_RESULT_H

#include "indicator.h"
#include "module_result_rule.h"
#include <map>

// Defines a module result.
struct classifier_module_result
{
	// Specifies the confidence the module gives to it, between 0 and 100.
	uint32_t confidence;

	// The list of indicators, if successful.
	std::vector<indicator> indicators;

	// The list of attributes stored with a detection.
	std::map<std::string, std::string> attributes;

	// For debug mode, a list of rules matched with heuristic modules.
	std::vector<module_result_rule> rules;
};

#endif
