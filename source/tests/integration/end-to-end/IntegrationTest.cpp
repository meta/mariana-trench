/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <boost/algorithm/string.hpp>
#include <boost/program_options.hpp>
#include <fmt/format.h>
#include <gtest/gtest.h>
#include <json/json.h>

#include <DexStore.h>
#include <JarLoader.h>
#include <RedexContext.h>

#include <mariana-trench/Context.h>
#include <mariana-trench/Filesystem.h>
#include <mariana-trench/JsonReaderWriter.h>
#include <mariana-trench/JsonValidation.h>
#include <mariana-trench/Log.h>
#include <mariana-trench/MarianaTrench.h>
#include <mariana-trench/TaintAnalysisPass.h>
#include <mariana-trench/tests/Test.h>

using namespace marianatrench;

namespace {

struct IntegrationTest : public test::ContextGuard,
                         public testing::TestWithParam<std::string> {};

std::filesystem::path root_directory() {
  return std::filesystem::path(__FILE__).parent_path() / "code";
}

std::string load_expected_json(
    const std::filesystem::path& directory,
    const std::string& filename) {
  try {
    std::string loaded_output;
    filesystem::load_string_file(directory / filename, loaded_output);
    return test::normalize_json_lines(loaded_output);
  } catch (std::exception& error) {
    ERROR(1, "Unable to load `{}`: {}", filename, error.what());
    return "";
  }
}

void compare_expected(
    const std::filesystem::path& directory,
    const std::string& filename,
    const std::string& expected,
    std::string actual) {
  actual = test::normalize_json_lines(actual);

  if (expected != actual) {
    filesystem::save_string_file(
        directory / fmt::format("{}.actual", filename), actual);
  }
  EXPECT_EQ(actual, expected);
}

void compare_expected(
    const std::filesystem::path& directory,
    const std::string& filename,
    const std::string& expected,
    const Json::Value& actual) {
  auto writer = JsonWriter::compact_writer();
  std::ostringstream actual_string;
  actual_string << "// @";
  actual_string << "generated\n";
  writer->write(actual, &actual_string);
  actual_string << "\n";
  compare_expected(directory, filename, expected, actual_string.str());
}

} // namespace

namespace marianatrench {

TEST_P(IntegrationTest, CompareFlows) {
  std::filesystem::path name = GetParam();
  LOG(1, "Test case `{}`", name);
  std::filesystem::path directory = root_directory() / name;

  std::string expected_output =
      load_expected_json(directory, "expected_output.json");
  std::string expected_class_hierarchies =
      load_expected_json(directory, "expected_class_hierarchies.json");
  std::string expected_overrides =
      load_expected_json(directory, "expected_overrides.json");
  std::string expected_call_graph =
      load_expected_json(directory, "expected_call_graph.json");
  std::string expected_dependencies =
      load_expected_json(directory, "expected_dependencies.json");

  Context context;

  std::vector<std::string> lifecycles_paths;
  auto lifecycles_path = directory / "lifecycles.json";
  if (std::filesystem::exists(lifecycles_path)) {
    lifecycles_paths.emplace_back(lifecycles_path.native());
  }

  std::vector<std::string> shims_paths;
  auto shims_path = directory / "shims.json";
  if (std::filesystem::exists(shims_path)) {
    shims_paths.emplace_back(shims_path.native());
  }

  auto generator_configuration_file = directory / "generator_config.json";
  std::vector<ModelGeneratorConfiguration> model_generators_configurations;
  if (std::filesystem::exists(generator_configuration_file)) {
    LOG(3, "Found generator configuration.");

    Json::Value json =
        JsonReader::parse_json_file(generator_configuration_file);
    for (const auto& value : JsonValidation::null_or_array(json)) {
      model_generators_configurations.emplace_back(
          ModelGeneratorConfiguration::from_json(value));
    }
  }

  auto model_generators_file = directory / "model_generators.models";
  std::vector<std::string> model_generator_search_paths;
  if (std::filesystem::exists(model_generators_file)) {
    LOG(3, "Found model generator. Will run model generation.");
    model_generator_search_paths.emplace_back(directory.native());
    model_generators_configurations.emplace_back(
        model_generators_file.stem().native());
  }
  auto field_models_file = directory / "field_models.json";
  auto literal_models_file = directory / "literal_models.json";
  bool propagate_across_arguments = "propagation_via_arg" == name.string();

  auto heuristics_file = directory / "heuristics.json";
  if (std::filesystem::exists(heuristics_file)) {
    LOG(3, "Found heuristics configuration.");
    Heuristics::init_from_file(std::filesystem::path(heuristics_file));
  }

  std::vector<std::string> assume_no_side_effects_configuration_paths;
  auto assume_no_side_effects_file = directory / "assume_no_side_effects.pro";
  if (std::filesystem::exists(assume_no_side_effects_file)) {
    assume_no_side_effects_configuration_paths.emplace_back(
        assume_no_side_effects_file.native());
  }

  // Read the configuration for this test case.
  context.options = std::make_unique<Options>(
      /* models_paths */
      std::vector<std::string>{(directory / "models.json").native()},
      /* field_models_path */
      std::filesystem::exists(field_models_file)
          ? std::vector<std::string>{field_models_file.string()}
          : std::vector<std::string>{},
      /* literal_models_path */
      std::filesystem::exists(literal_models_file)
          ? std::vector<std::string>{literal_models_file.string()}
          : std::vector<std::string>{},
      /* rules_paths */
      std::vector<std::string>{(directory / "rules.json").native()},
      /* lifecycles_paths */
      lifecycles_paths,
      /* shims_path */ shims_paths,
      /* proguard_configuration_paths */ std::vector<std::string>{},
      /* sequential */ true,
      /* skip_source_indexing */ false,
      /* skip_analysis */ false,
      model_generators_configurations,
      model_generator_search_paths,
      /* remove_unreachable_code */ false,
      /* emit_all_via_cast_features */ true,
      /* source_root_directory */ directory.string(),
      /* enable_cross_component_analysis */ true,
      /* export_origins_mode */ ExportOriginsMode::Always,
      /* analysis_mode */ AnalysisMode::Normal,
      propagate_across_arguments,
      assume_no_side_effects_configuration_paths);

  // Load test Java classes
  std::filesystem::path dex_path = test::find_dex_path(directory);
  LOG(3, "Dex path is `{}`", dex_path);

  DexMetadata dexmetadata;
  dexmetadata.set_id("classes");
  DexStore root_store(dexmetadata);
  root_store.add_classes(test::load_classes_from_dex_file(dex_path));
  context.stores.push_back(root_store);

  // Build shared infrastructure.
  MarianaTrench::initialize_context(context);

  // Run taint analysis.
  TaintAnalysisPass taint_pass;
  taint_pass.run(context);

  // Compare the results.
  compare_expected(
      directory,
      "expected_output.json",
      expected_output,
      taint_pass.registry().dump_models());
  compare_expected(
      directory,
      "expected_class_hierarchies.json",
      expected_class_hierarchies,
      context.class_hierarchies->to_json());
  compare_expected(
      directory,
      "expected_overrides.json",
      expected_overrides,
      context.overrides->to_json());
  compare_expected(
      directory,
      "expected_call_graph.json",
      expected_call_graph,
      context.call_graph->to_json());
  compare_expected(
      directory,
      "expected_dependencies.json",
      expected_dependencies,
      context.dependencies->to_json());
}

MT_INSTANTIATE_TEST_SUITE_P(
    Integration,
    IntegrationTest,
    testing::ValuesIn(test::sub_directories(root_directory())));

} // namespace marianatrench
