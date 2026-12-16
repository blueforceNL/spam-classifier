#include "heuristic.h"
#include <encodings.h>
#include <vector>
#include <algorithm>
#include <regex>

#define MIN_SCRIPT_LENGTH 128
#define MAX_NUMBER_OF_ATTACHMENTS (uint32_t)3
#define MAX_EXTENSION_LENGTH 5
#define MIN_CC_ENTRIES 7
#define MIN_SPACE_SLED 8

// List of file extensions marked as suspicious for spam emails. Not a very strong check, but different rules stack on top of each other.
std::vector<std::string> list_of_suspicious_attachment_exts = {
	"htm", "html", "iso", "img", "lnk", "js", "vbs", "hta", "one", "svg", "xlsm", "docm", "exe", "bat", "com", "dll", "sys"
};

// List of known legitimate X-Mailer header values.
std::vector<std::string> list_of_known_legitimate_x_mailers = {
	"Apple Mail", "iPhone Mail", "iPad Mail", "Infraware POLARIS Mobile Mailer", "Microsoft", "FMMailer", "OxiMailing",
	"Coremail MTA server", "SwiftMailer", "Smart_Send", "PHPMailer", "Pegasus Mail", "Exim", "MailMasterPC", "MLSMTP",
	"SamLogic", "Blat", "Postfix", "Zoho Campaigns", "ActiveCampaign", "Foxmail", "Sendy", "Sendinblue", "WebService",
	"Create Send", "Espacebusiness", "Criaenvio", "e-Com", "WMail", "Mailchimp", "ElasticEmail", "XWall", "Alimail",
	"Open-Xchange", "Chilkat", "HMail", "eC-Messenger", "MedicareKitMailer", "Thunderbird", "Enormail", "Dolibarr",
	"XMail", "Oracle", "Evensun", "WPMailSMTP", "TOPdesk", "MailSender", "Zendesk", "Zimbra"
};

// Splits a string into a vector by separator.
static std::vector<std::string> split_string_by_sep(const std::string &text, const char sep)
{
	std::vector<std::string> tokens;
	uint64_t start = 0, end = 0;
	while ((end = text.find(sep, start)) != std::string::npos)
	{
		tokens.push_back(text.substr(start, end - start));
		start = end + 1;
	}

	tokens.push_back(text.substr(start));
	return tokens;
}

// Tests the HTML body for script tags having a minimum length.
// Email clients should ignore scripts, but attackers still like to try.
// Script tags enclosed inside the script will be incorrectly identified as the closing tag, but that doesn't matter too much.
static bool test_html_script_tags(const std::string& body)
{
	// Find first occurrence of script tag.
	auto script_start = body.find("<script>");
	if (script_start == std::string::npos) return false;

	// Now find the nearest closing tag.
	auto script_end = body.find("</script>", script_start + 1);
	if (script_end == std::string::npos) return false;

	// Still here, so we have a completed script block inside the email. Test for the length as final check.
	const uint32_t script_length = script_end - (script_start + 8);
	return script_length >= MIN_SCRIPT_LENGTH;
}

// Tests the email message body for potentially failed template fields; indicating a bulk mailer was used to send the email.
static bool contains_failed_templating_variables(const std::string& body)
{
	std::regex placeholder_pattern("\\{\\{[a-zA-Z0-9_ ]+\\}\\}");
	std::smatch match;
	return std::regex_search(body, match, placeholder_pattern);
}

// Performs brief lexical checks against the subject; the ratio of upper/lowercase characters and minimum length.
// Subjects only having uppercase letters and consist of those for at two thirds are suspicious.
static bool is_subject_questionable(const std::string& subject)
{
	// We require at least a subject of 8 characters in length.
	if (subject.length() < 8) return false;

	// Count the number of uppercase characters, spaces and digits.
	uint32_t uppercase = 0;
	uint32_t sled_length = 0;
	uint32_t max_sled_length = 0;
	for (uint32_t i = 0; i < subject.length(); ++i)
	{
		if (std::isupper(subject[i]))
		{
			++uppercase;
			max_sled_length = std::max(sled_length, max_sled_length);
			sled_length = 0;
		}
		else
		{
			// Check for a sled of spaces.
			if (subject[i] == 0x20)
			{
				if (sled_length) ++sled_length;
				else sled_length = 1;
			}
			else
			{
				// Reset sled counter.
				max_sled_length = std::max(sled_length, max_sled_length);
				sled_length = 0;
			}
		}
	}

	// Calculate ratio of uppercase characters relative to the length.
	double upper_ratio = (double)uppercase / subject.length();

	// Subjects consisting solely of uppercase characters (at least 2/3 of total length), spaces and digits are questionable.
	if (upper_ratio >= 0.66) return true;

	// Another interesting condition is a significant sled of spaces which may be used to push the subject out of view from the reader in an email client.
	if (max_sled_length >= MIN_SPACE_SLED) return true;

	// Still here, so not questionable.
	return false;
}

// Tests whether there are attachments having a file extension suggesting a high risk in an email message.
// Returns the number of matching attachments to be reduced to a boolean later.
static uint32_t has_questionable_attachment_exts(nlohmann::json& attachment_input)
{
	// Iterate through attachments and test the file extensions.
	uint32_t num_matches = 0;
	for (auto const& att : attachment_input)
	{
		// Sanity check on filename field. It must be present.
		if (att.find("filename") == att.end()) continue;

		// Extract filename and test for substrings.
		const auto& filename = att["filename"].get<std::string>();
		auto ext_pos = filename.rfind(".");
		if (ext_pos != std::string::npos && ext_pos > 0)
		{
			// Store the file extensions without the dot.
			const uint32_t ext_length = filename.length() - ext_pos - 1;
			const std::string ext_str(filename.c_str() + ext_pos + 1, ext_length);

			// Test whether it is included in the suspicious extensions list.
			if (std::find(list_of_suspicious_attachment_exts.begin(), list_of_suspicious_attachment_exts.end(), ext_str) != list_of_suspicious_attachment_exts.end()) ++num_matches;

			// Continue to find another file extension; a double one (or more) could be suspicious.
			auto next_ext_pos = filename.rfind(".", ext_pos - 1);
			if (next_ext_pos != std::string::npos)
			{
				// A normal file extension should not be longer than 5 characters. That is the boundary we set to avoid too many false positives.
				if (ext_pos - next_ext_pos - 1 <= MAX_EXTENSION_LENGTH)
				{
					// Found another file extension, making this one double.
					++num_matches;
				}
			}
		}
	}

	return num_matches;
}

// Obtains the right hand side of an email address or message ID.
static bool get_right_hand_side(const std::string& input, std::string& output)
{
	// Check if there is an '@' sign to find in the input string and that there is something after it.
	const auto at_sign_pos = input.find("@");
	if (at_sign_pos == std::string::npos || at_sign_pos == input.length() - 1) return false;

	// Extract the second part.
	output = input.substr(at_sign_pos + 1);
	return true;
}

// Analyzes mail message features using heuristics and outputs a score based on those results.
bool heuristic_proc(nlohmann::json& input, classifier_module_result& output)
{
	// We start with a score of zero, since we have no idea what we are dealing with yet.
	uint32_t score = 0;

	// Get mail component of input, sanity check it first.
	if (input.find("mail") == input.end()) return false;
	const auto mail_input = input["mail"];

	// Obtain body if applicable and decode it. Some strings and patterns need to be tested on the lower-case body so we get that as well.
	std::string body;
	std::string lower_body;
	if (mail_input.find("encoded_body") != mail_input.end())
	{
		body = base64_decode(mail_input["encoded_body"]);

		// After decoding the body, canonicalize it into another buffer.
		lower_body.reserve(body.size());
		std::transform(body.begin(), body.end(), std::back_inserter(lower_body), [](unsigned char c) { return std::tolower(c); });
	}

	// Rule 1: script tags inside the body having a minimum, non-trivial length, add to the score of suspiciousness.
	if (test_html_script_tags(lower_body))
	{
		output.rules.push_back(module_result_rule(1, "Script tags inside mail body with a minimum, non-trivial length", 10));
		score += 10;
	}

	// Rule 2: not very strong but quite suspicious: a simple check for iframe tags occurring after each other.
	auto first_iframe_pos = lower_body.find("<iframe");
	if (first_iframe_pos != std::string::npos && lower_body.find("/iframe>", first_iframe_pos + 1) != std::string::npos)
	{
		output.rules.push_back(module_result_rule(2, "Possible iframe start and end tags detected in mail body", 5));
		score += 5;
	}

	// Perform detection rules on attachments.
	if (mail_input.find("num_attachments") != mail_input.end() && mail_input["num_attachments"] > 0 && input.find("attachments") != input.end())
	{
		// Rule 3: some attachment file extensions are likely to contain scripts. Take into account the number of attachments
		// but with a certain ceiling to avoid dominating the score with ten attachments. After all, we don't expect a lot of
		// attachments inside a phishing email.
		const uint32_t num_questionable_ext_matches = has_questionable_attachment_exts(input["attachments"]);
		if (num_questionable_ext_matches)
		{
			const uint32_t rule_3_score = std::min(num_questionable_ext_matches, MAX_NUMBER_OF_ATTACHMENTS) * 5;
			score += rule_3_score;
			output.rules.push_back(module_result_rule(3, "Suspicious file extensions or double file extensions in attachments", rule_3_score));
		}

		// Rule 4: a mismatch between the actual MIME-type the sender-specified Content-Type is suspicious.
		for (auto const& att : input["attachments"])
		{
			// Do a sanity check on the fields involved.
			if (att.find("mime_type") == att.end() || att["mime_type"].is_null() || att.find("content_type") == att.end() || att["content_type"].is_null()) continue;

			// Compare the MIME-types.
			if (att["mime_type"] != att["content_type"])
			{
				// Found a mismatch, increase the score once to avoid dominating the final score by accident.
				output.rules.push_back(module_result_rule(4, "Mismatch between attachment Content-Type header and locally computed MIME-type", 10));
				score += 10;
				break;
			}
		}
	}

	// Run some tests on the sender.
	bool sender_domain_detected = false;
	if (mail_input.find("sender") != mail_input.end() && !mail_input["sender"].is_null())
	{
		// Extract the sender domain.
		std::string sender_domain;
		if (get_right_hand_side(mail_input["sender"], sender_domain))
		{
			// Test the sender domain against the message ID. By convention the right size of the ID must match the sender domain.
			sender_domain_detected = true;
			if (mail_input.find("message_id") != mail_input.end())
			{
				// Rule 5: missing message ID header is suspicious.
				if (mail_input["message_id"].is_null())
				{
					score += 10;
					output.rules.push_back(module_result_rule(5, "missing message ID header is suspicious", 10));
				}
				else
				{
					// Extract domain part from message ID as well, but remove the trailing '>' first.
					std::string message_id_right;
					if (get_right_hand_side(mail_input["message_id"], message_id_right))
					{
						// Rule 6: a mismatch between the sender domain and message ID.
						if (message_id_right != sender_domain)
						{
							score += 10;
							output.rules.push_back(module_result_rule(6, "Mismatch between sender domain and right-hand side of message ID", 10));
						}
					}
				}
			}
		}
	}

	// Test the X-Mailer header value against known good ones and identify garbage.
	if (mail_input.find("x_mailer") != mail_input.end() && !mail_input["x_mailer"].is_null())
	{
		const std::string& x_mailer = mail_input["x_mailer"];
		bool is_known_good = false;
		for (auto& known_x_mailer : list_of_known_legitimate_x_mailers)
		{
			// Rule 7: Unknown X-Mailer header value.
			if (x_mailer.starts_with(known_x_mailer))
			{
				is_known_good = true;
				break;
			}
		}

		// Found it not to match a known good ones?
		if (!is_known_good)
		{
			score += 10;
			output.rules.push_back(module_result_rule(7, "Unknown X-Mailer header value", 10));
		}
	}

	// Some bulk mailers have failed templates, resulting in that the body contains placeholders. Test the body for placeholders.
	// Rule 8: Potential placeholder variables inside email body indicate bulk mailer.
	if (contains_failed_templating_variables(body))
	{
		score += 10;
		output.rules.push_back(module_result_rule(8, "Potential placeholder variables inside email body indicate bulk mailer", 10));
	}

	// Rule 9: Many email addresses in the CC list on trapped mail point to a slice of a spammers recipient list.
	if (mail_input.find("cc") != mail_input.end() && !mail_input["cc"].is_null())
	{
		// Split CC list into separate email addresses so we can count them.
		auto cc_list = split_string_by_sep(mail_input["cc"], ',');
		if (cc_list.size() >= MIN_CC_ENTRIES)
		{
			score += 10;
			output.rules.push_back(module_result_rule(9, "Many email addresses in the CC list on trapped mail point to a slice of a spammers recipient list", 10));
		}
	}

	// Assess the receiver domain.
	if (input.find("domain") != input.end() && !input["domain"].is_null())
	{
		// Rule 10: If the recipient domain is not sinkholed, the sender might be spoofed.
		auto domain_obj = input["domain"];
		if (domain_obj.find("sinkholed") != domain_obj.end() && !domain_obj["sinkholed"].is_null())
		{
			if (!domain_obj["sinkholed"])
			{
				score += 10;
				output.rules.push_back(module_result_rule(10, "If the recipient domain is not sinkholed, the sender might be spoofed", 10));
			}
		}
	}

	// Assess sender domain information too.
	if (input.find("sender_domain") != input.end() && !input["sender_domain"].is_null())
	{
		// Rule 11: If the sender domain is sinkholed, it might be spoofed.
		auto domain_obj = input["sender_domain"];
		if (domain_obj.find("sinkholed") != domain_obj.end() && !domain_obj["sinkholed"].is_null())
		{
			if (domain_obj["sinkholed"])
			{
				score += 10;
				output.rules.push_back(module_result_rule(11, "If the sender domain is sinkholed, it might be spoofed", 10));
			}
		}

	}
	else
	{
		// Check the sender field to double check there is probably no domain and email address in there.
		// Rule 15: No sender domain in the headers, but just a name or something else is odd.
		if (!sender_domain_detected)
		{
			score += 10;
			output.rules.push_back(module_result_rule(15, "No sender domain in the headers, but just a name or something else is odd", 10));
		}
	}

	// Assess the difference in actual receive timestamp and the timestamp specified in the mail headers.
	if (mail_input.find("timestamp_diff") != mail_input.end() && !mail_input["timestamp_diff"].is_null())
	{
		// Rule 12: Email has a timestamp at least three days in the future.
		if (mail_input["timestamp_diff"] <= -3)
		{
			score += 10;
			output.rules.push_back(module_result_rule(12, "Email has a timestamp at least three days in the future", 10));
		}
		else if (mail_input["timestamp_diff"] >= 14)
		{
			// Rule 13: Email timestamp is at least two weeks in the past.
			score += 10;
			output.rules.push_back(module_result_rule(13, "Email timestamp is at least two weeks in the past", 10));
		}
	}

	// Rule 14: Subject containing solely uppercase characters or sleds of spaces are questionable.
	if (mail_input.find("subject") != mail_input.end() && !mail_input["subject"].is_null() && is_subject_questionable(mail_input["subject"]))
	{
		score += 10;
		output.rules.push_back(module_result_rule(14, "Subject containing solely uppercase characters or sleds of spaces are questionable", 10));
	}

	// Did any of the rules match? If so, output the result object.
	if (!score) return false;

	// Still here, so return a positive result.
	output.confidence = score;
	return true;
}
