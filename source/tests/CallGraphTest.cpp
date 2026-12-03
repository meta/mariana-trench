/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

#include <gmock/gmock.h>
#include <algorithm>

#include <gtest/gtest.h>

#include <DexUtil.h>

#include <mariana-trench/CallGraph.h>
#include <mariana-trench/Redex.h>
#include <mariana-trench/tests/Test.h>

namespace marianatrench {

namespace {

bool call_target_indices_are_equal(
    const std::vector<CallTarget>& actual,
    const std::vector<CallTarget>& expected) {
  if (actual.size() != expected.size()) {
    return false;
  }

  return std::is_permutation(
      actual.begin(),
      actual.end(),
      expected.begin(),
      expected.end(),
      [](const CallTarget& target1, const CallTarget& target2) {
        return target1.resolved_base_callee() ==
            target2.resolved_base_callee() &&
            target1.call_index() == target2.call_index();
      });
}

void make_interface(const DexType* type) {
  type_class(type)->set_access(ACC_PUBLIC | ACC_INTERFACE | ACC_ABSTRACT);
}

void set_interfaces(
    const DexType* type,
    const std::vector<const DexType*>& interfaces) {
  DexTypeList::ContainerType list;
  for (const auto* interface : interfaces) {
    list.push_back(const_cast<DexType*>(interface));
  }
  type_class(type)->set_interfaces(
      DexTypeList::make_type_list(std::move(list)));
}

const Method* MT_NULLABLE
single_callee(const Context& context, const DexMethod* dex_method) {
  auto callees = context.call_graph->callees(context.methods->get(dex_method));
  if (callees.size() != 1) {
    return nullptr;
  }
  return callees[0].resolved_base_callee();
}

} // namespace

class CallGraphTest : public test::Test {};

TEST_F(CallGraphTest, CallIndices) {
  Scope scope;

  auto* dex_callee =
      marianatrench::redex::create_void_method(scope, "LUtil;", "call");
  auto* inherited_dex_method = marianatrench::redex::create_void_method(
      scope,
      "LParent;",
      "inherited_method",
      /* parameter_types */ "",
      /* return_type */ "V",
      /* super */ nullptr,
      /* is_static */ true);
  marianatrench::redex::create_class(
      scope,
      "LChild1;",
      /* super */ inherited_dex_method->get_class());
  marianatrench::redex::create_class(
      scope,
      "LChild2;",
      /* super */ inherited_dex_method->get_class());
  auto* dex_method =
      marianatrench::redex::create_method(scope, "LMainActivity;", R"(
    (method (public) "LMainActivity;.onCreate:()V"
     (
      (load-param-object v0)
      (invoke-direct (v0) "LUtil;.call:()V")
      (invoke-direct (v0) "LUtil;.call:()V")
      (invoke-static () "LParent;.inherited_method:()V")
      (invoke-static () "LChild1;.inherited_method:()V")
      (invoke-static () "LChild2;.inherited_method:()V")
      (return-void)
     )
    )
  )");
  DexStore store("stores");
  store.add_classes(scope);

  auto context = test::make_context(store);
  const auto* callee = context.methods->get(dex_callee);
  const auto* method = context.methods->get(dex_method);
  const auto* inherited_method = context.methods->get(inherited_dex_method);
  auto callees = context.call_graph->callees(method);
  EXPECT_TRUE(call_target_indices_are_equal(
      callees,
      {
          CallTarget::static_call(
              /* instruction */ nullptr,
              callee,
              CallTarget::CallKind::Normal,
              /* call_index */ 0),
          CallTarget::static_call(
              /* instruction */ nullptr,
              callee,
              CallTarget::CallKind::Normal,
              /* call_index */ 1),
          // Call targets count the raw callee from the instruction rather than
          // the resolved callee
          CallTarget::static_call(
              /* instruction */ nullptr,
              inherited_method,
              CallTarget::CallKind::Normal,
              /* call_index */ 0),
          CallTarget::static_call(
              /* instruction */ nullptr,
              inherited_method,
              CallTarget::CallKind::Normal,
              /* call_index */ 0),
          CallTarget::static_call(
              /* instruction */ nullptr,
              inherited_method,
              CallTarget::CallKind::Normal,
              /* call_index */ 0),
      }));
}

TEST_F(CallGraphTest, ArtificialCallIndices) {
  Scope scope;
  create_object_class();

  marianatrench::redex::create_void_method(scope, "LUtil;", "call");
  auto anonymous_class_callees = marianatrench::redex::create_methods(
      scope,
      "LMainActivity$1;",
      {R"(
        (method (public) "LMainActivity$1;.method1:()V"
        (
          (load-param-object v0)
          (invoke-direct (v0) "Ljava/lang/Object;.<init>:()V")
          (return-void)
        ))
      )",
       R"(
        (method (public) "LMainActivity$1;.method2:()V"
        (
          (load-param-object v0)
          (invoke-direct (v0) "LUtil;.call:()V")
          (return-void)
        ))
    )"});
  auto anonymous_class_for_iput_callees = marianatrench::redex::create_methods(
      scope,
      "LMainActivity$2;",
      {R"(
        (method (public) "LMainActivity$2;.method3:()V"
        (
          (load-param-object v0)
          (invoke-direct (v0) "Ljava/lang/Object;.<init>:()V")
          (return-void)
        ))
      )",
       R"(
        (method (public) "LMainActivity$2;.method4:()V"
        (
          (load-param-object v0)
          (invoke-direct (v0) "LUtil;.call:()V")
          (return-void)
        ))
    )"});

  // When a method with no code (external method/abstract method) gets an
  // anonymous class as a callee, then we add artificial calls to all of its
  // methods
  marianatrench::redex::create_void_method(
      scope,
      "LThing;",
      "method",
      /* parameter_types */ "LRunnable;",
      /* return_type */ "V",
      /* super */ nullptr,
      /* is_static */ true,
      /* is_private */ false,
      /* is_native */ false,
      /* is_abstract */ true);

  auto* dex_method =
      marianatrench::redex::create_method(scope, "LMainActivity;", R"(
    (method (public) "LMainActivity;.onCreate:()V"
     (
      (load-param-object v0)
      (new-instance "LMainActivity$1;")
      (move-result-pseudo-object v1)
      (invoke-static (v1) "LThing;.method:(LRunnable;)V")
      (invoke-static (v1) "LThing;.method:(LRunnable;)V")
      (new-instance "LMainActivity$2;")
      (move-result-pseudo-object v2)
      (iput-object v2 v0 "LMainActivity;.field:Ljava/jang/Object;")
      (return-void)
     )
    )
  )");
  DexStore store("stores");
  store.add_classes(scope);

  auto context = test::make_context(store);
  const auto* method = context.methods->get(dex_method);
  const auto* anonymous_callee1 =
      context.methods->get(anonymous_class_callees[0]);
  const auto* anonymous_callee2 =
      context.methods->get(anonymous_class_callees[1]);

  std::vector<CallTarget> artificial_callee_targets;
  for (const auto& [_, artificial_callees] :
       context.call_graph->artificial_callees(method)) {
    for (const auto& callee : artificial_callees) {
      artificial_callee_targets.push_back(callee.call_target);
    }
  }
  EXPECT_TRUE(call_target_indices_are_equal(
      artificial_callee_targets,
      {
          // Providing an anonymous class as an arg to a method with no code
          // causes artificial callees
          CallTarget::static_call(
              /* instruction */ nullptr,
              anonymous_callee1,
              CallTarget::CallKind::AnonymousClass,
              /* call_index */ 0),
          CallTarget::static_call(
              /* instruction */ nullptr,
              anonymous_callee1,
              CallTarget::CallKind::AnonymousClass,
              /* call_index */ 1),
          CallTarget::static_call(
              /* instruction */ nullptr,
              anonymous_callee2,
              CallTarget::CallKind::AnonymousClass,
              /* call_index */ 0),
          CallTarget::static_call(
              /* instruction */ nullptr,
              anonymous_callee2,
              CallTarget::CallKind::AnonymousClass,
              /* call_index */ 1),
          // Assigning an anonymous class to a field causes artificial callees
          CallTarget::static_call(
              /* instruction */ nullptr,
              context.methods->get(anonymous_class_for_iput_callees[0]),
              CallTarget::CallKind::AnonymousClass,
              /* call_index */ 0),
          CallTarget::static_call(
              /* instruction */ nullptr,
              context.methods->get(anonymous_class_for_iput_callees[1]),
              CallTarget::CallKind::AnonymousClass,
              /* call_index */ 0),
      }));
}

TEST_F(CallGraphTest, ShimCallIndices) {
  Scope scope;

  auto dex_shimmed_method1 =
      marianatrench::redex::create_void_method(scope, "LShimmed1;", "method");
  auto dex_shimmed_method2 = marianatrench::redex::create_void_method(
      scope,
      "LShimmed2;",
      "static_method",
      /* parameter_types */ "",
      /* return_type */ "V",
      /* super */ nullptr,
      /* is_static */ true);

  // Note: shim is defined in file: tests/shims.json
  marianatrench::redex::create_void_method(
      scope, "LExample;", "methodToShim", /* parameter_types */ "LShimmed1;");

  auto* dex_method =
      marianatrench::redex::create_method(scope, "LMainActivity;", R"(
    (method (public) "LMainActivity;.onCreate:()V"
     (
      (load-param-object v0)
      (new-instance "LShimmed1;")
      (move-result-pseudo-object v1)
      (invoke-direct (v0 v1) "LExample;.methodToShim:(LShimmed1;)V")
      (invoke-direct (v0 v1) "LExample;.methodToShim:(LShimmed1;)V")
      (return-void)
     )
    )
  )");
  DexStore store("stores");
  store.add_classes(scope);

  auto context = test::make_context(store);
  const auto* method = context.methods->get(dex_method);
  std::vector<CallTarget> artificial_callee_targets;
  for (const auto& [_, artificial_callees] :
       context.call_graph->artificial_callees(method)) {
    for (const auto& callee : artificial_callees) {
      artificial_callee_targets.push_back(callee.call_target);
    }
  }

  auto* shimmed_method1 = context.methods->get(dex_shimmed_method1);
  auto* shimmed_method2 = context.methods->get(dex_shimmed_method2);
  EXPECT_TRUE(call_target_indices_are_equal(
      artificial_callee_targets,
      {
          CallTarget::virtual_call(
              /* instruction */ nullptr,
              shimmed_method1,
              /* receiver_type */ shimmed_method1->parameter_type(0),
              /* receiver_local_extends */ nullptr,
              *context.class_hierarchies,
              *context.overrides,
              CallTarget::CallKind::Shim,
              /* call_index */ 0),
          CallTarget::static_call(
              /* instruction */ nullptr,
              shimmed_method2,
              CallTarget::CallKind::Shim,
              /* call_index */ 0),
          CallTarget::virtual_call(
              /* instruction */ nullptr,
              shimmed_method1,
              /* receiver_type */ shimmed_method1->parameter_type(0),
              /* receiver_local_extends */ nullptr,
              *context.class_hierarchies,
              *context.overrides,
              CallTarget::CallKind::Shim,
              /* call_index */ 1),
          CallTarget::static_call(
              /* instruction */ nullptr,
              shimmed_method2,
              CallTarget::CallKind::Shim,
              /* call_index */ 1),
      }));
}

TEST_F(CallGraphTest, FieldIndices) {
  Scope scope;
  auto* dex_inherited_field = marianatrench::redex::create_field(
      scope, "LParent;", {"mInherited", type::java_lang_Object()});
  marianatrench::redex::create_class(
      scope, "LChild1;", /* super */ dex_inherited_field->get_class());
  marianatrench::redex::create_class(
      scope, "LChild2;", /* super */ dex_inherited_field->get_class());
  auto* dex_static_field = marianatrench::redex::create_field(
      scope,
      "LClass;",
      {"mStatic", type::java_lang_Object()},
      /* super */ nullptr,
      /* is_static */ true);

  auto* dex_method =
      marianatrench::redex::create_method(scope, "LMainActivity;", R"(
    (method (public) "LMainActivity;.onCreate:()V"
     (
      (load-param-object v0)
      (new-instance "Ljava/lang/Object;")
      (move-result-pseudo-object v1)
      (sput-object v1 "LClass;.mStatic:Ljava/lang/Object;")
      (new-instance "LParent;")
      (move-result-pseudo-object v2)
      (iput-object v1 v2 "LParent;.mInherited:Ljava/lang/Object;")
      (new-instance "LChild1;")
      (move-result-pseudo-object v2)
      (iput-object v1 v2 "LChild1;.mInherited:Ljava/lang/Object;")
      (new-instance "LChild2;")
      (move-result-pseudo-object v2)
      (iput-object v1 v2 "LChild2;.mInherited:Ljava/lang/Object;")
      (iput-object v1 v2 "LChild2;.mInherited:Ljava/lang/Object;")
      (sput-object v1 "LClass;.mStatic:Ljava/lang/Object;")
      (return-void)
     )
    )
  )");
  DexStore store("stores");
  store.add_classes(scope);

  auto context = test::make_context(store);
  const auto* method = context.methods->get(dex_method);
  const auto* inherited_field = context.fields->get(dex_inherited_field);
  const auto* static_field = context.fields->get(dex_static_field);
  auto field_targets = context.call_graph->resolved_field_accesses(method);
  std::vector<FieldTarget> expected_targets = {
      FieldTarget{static_field, 0},
      FieldTarget{inherited_field, 0},
      FieldTarget{inherited_field, 0},
      FieldTarget{inherited_field, 0},
      FieldTarget{inherited_field, 1},
      FieldTarget{static_field, 1}};
  EXPECT_TRUE(
      std::is_permutation(
          field_targets.begin(),
          field_targets.end(),
          expected_targets.begin(),
          expected_targets.end()));
}

TEST_F(CallGraphTest, ReturnIndices) {
  Scope scope;
  marianatrench::redex::create_class(
      scope, "LSomething;", /* super */ type::java_lang_Object());
  auto* dex_method =
      marianatrench::redex::create_method(scope, "LMainActivity;", R"(
    (method (public) "LMainActivity;.someMethod:(I)Ljava/lang/Object;"
     (
      (load-param v4)
      (load-param v0)
      (const-wide v1 0)
      (cmp-long v2 v0 v1)
      (if-lez v2 :true)
      (new-instance "Ljava/lang/Object;")
      (move-result-pseudo-object v3)
      (return-object v3)
      (:true)
      (new-instance "LSomething;")
      (move-result-pseudo-object v3)
      (return-object v3)
     )
    )
  )");

  DexStore store("stores");
  store.add_classes(scope);

  auto context = test::make_context(store);
  const auto* method = context.methods->get(dex_method);
  auto return_indices = context.call_graph->return_indices(method);
  std::vector<TextualOrderIndex> expected_return_indices = {0, 1};
  EXPECT_TRUE(
      std::is_permutation(
          return_indices.begin(),
          return_indices.end(),
          expected_return_indices.begin(),
          expected_return_indices.end()));
}

TEST_F(CallGraphTest, ArrayAllocation) {
  Scope scope;
  marianatrench::redex::create_class(
      scope, "LSomething;", /* super */ type::java_lang_Object());
  auto* dex_method =
      marianatrench::redex::create_method(scope, "LMainActivity;", R"(
    (method (public) "LMainActivity;.someMethod:()V"
     (
      (load-param v0)
      (const v1 10)
      (new-array v1 "[I")
      (move-result-pseudo-object v2)

      (const-string "hello")
      (move-result-pseudo-object v3)
      (check-cast v3 "Ljava/lang/String;")
      (move-result-pseudo-object v4)
      (filled-new-array (v5) "[Ljava/lang/String;")
      (move-result-object v6)

      (new-array v1 "[I")
      (move-result-pseudo-object v7)

      (const v8 2)
      (filled-new-array (v8) "[Ljava/lang/String;")
      (move-result-object v9)

      (return-void)
     )
    )
  )");

  DexStore store("stores");
  store.add_classes(scope);

  auto context = test::make_context(store);
  const auto* method = context.methods->get(dex_method);
  auto array_allocation_indices =
      context.call_graph->array_allocation_indices(method);
  std::vector<TextualOrderIndex> expected_array_allocation_indices = {
      0, 1, 2, 3};
  EXPECT_TRUE(
      std::is_permutation(
          array_allocation_indices.begin(),
          array_allocation_indices.end(),
          expected_array_allocation_indices.begin(),
          expected_array_allocation_indices.end()));
}

TEST_F(CallGraphTest, VirtualCalleeStats) {
  Scope scope;

  marianatrench::redex::create_void_method(scope, "LUtil;", "call");
  auto* inherited_dex_method = marianatrench::redex::create_void_method(
      scope,
      "LParent;",
      "inherited_method",
      /* parameter_types */ "",
      /* return_type */ "V",
      /* super */ nullptr);
  marianatrench::redex::create_void_method(
      scope,
      "LChild1;",
      "inherited_method",
      /* parameter_types */ "",
      /* return_type */ "V",
      /* super */ inherited_dex_method->get_class());
  marianatrench::redex::create_void_method(
      scope,
      "LChild2;",
      "inherited_method",
      /* parameter_types */ "",
      /* return_type */ "V",
      /* super */ inherited_dex_method->get_class());
  marianatrench::redex::create_method(scope, "LMainActivity;", R"(
    (method (public) "LMainActivity;.onCreate:(LParent;LChild1;)V"
     (
      (load-param-object v0)
      (load-param-object v1)
      (load-param-object v2)
      (invoke-virtual (v1) "LParent;.unresolved_method:()V")
      (invoke-direct (v0) "LUtil;.call:()V")
      (invoke-direct (v2) "LParent;.inherited_method:()V")
      (invoke-virtual (v2) "LChild1;.inherited_method:()V")
      (invoke-virtual (v2) "LChild1;.inherited_method:()V")
      (invoke-virtual (v1) "LParent;.inherited_method:()V")
      (invoke-virtual (v1) "LParent;.inherited_method:()V")
      (invoke-virtual (v2) "LChild1;.inherited_method:()V")
      (return-void)
     )
    )
  )");
  DexStore store("stores");
  store.add_classes(scope);

  auto context = test::make_context(store);
  {
    auto stats = context.call_graph->compute_stats(/* override_threshold */ 2);

    EXPECT_EQ(stats.virtual_callsites_stats.total, 5);
    // The first 3 call-sites are ignored (unresolved or not virtual).
    // Calls to Parent.*() resolve to 3 targets (Parent, Child1, Child2).
    // Calls to Child1.*() resolve to 1 target.
    // Histogram of num targets per call-site: [1, 1, 3, 3, 1]
    EXPECT_DOUBLE_EQ(stats.virtual_callsites_stats.average, 9 / 5.0);
    EXPECT_EQ(stats.virtual_callsites_stats.p50, 1);
    EXPECT_EQ(stats.virtual_callsites_stats.p90, 3);
    EXPECT_EQ(stats.virtual_callsites_stats.p99, 3);
    EXPECT_EQ(stats.virtual_callsites_stats.min, 1);
    EXPECT_EQ(stats.virtual_callsites_stats.max, 3);
    EXPECT_DOUBLE_EQ(
        stats.virtual_callsites_stats.percentage_above_threshold,
        100 * 2 / 5.0);
  }

  {
    // Verify with smaller override threshold.
    auto stats = context.call_graph->compute_stats(/* override_threshold */ 0);
    EXPECT_DOUBLE_EQ(
        stats.virtual_callsites_stats.percentage_above_threshold, 100);
  }

  {
    // Verify with larger override threshold.
    auto stats = context.call_graph->compute_stats(/* override_threshold */ 4);
    EXPECT_DOUBLE_EQ(
        stats.virtual_callsites_stats.percentage_above_threshold, 0);
  }

  {
    // Verify override threshold is exclusive, i.e. strictly > 3.
    auto stats = context.call_graph->compute_stats(/* override_threshold */ 3);
    EXPECT_DOUBLE_EQ(
        stats.virtual_callsites_stats.percentage_above_threshold, 0);
  }
}

TEST_F(CallGraphTest, LocalExtendsKeepInheritedImplementation) {
  Scope scope;

  // `LDefault;` inherits `log` from `LAbstract;`. `LDeep;` overrides it.
  auto* base_dex_method =
      marianatrench::redex::create_void_method(scope, "LBase;", "log");
  auto* abstract_dex_method = marianatrench::redex::create_void_method(
      scope,
      "LAbstract;",
      "log",
      /* parameter_types */ "",
      /* return_type */ "V",
      /* super */ base_dex_method->get_class());
  marianatrench::redex::create_class(
      scope, "LDefault;", /* super */ abstract_dex_method->get_class());
  auto* deep_dex_method = marianatrench::redex::create_void_method(
      scope,
      "LDeep;",
      "log",
      /* parameter_types */ "",
      /* return_type */ "V",
      /* super */ abstract_dex_method->get_class());
  auto* other_dex_method = marianatrench::redex::create_void_method(
      scope,
      "LOther;",
      "log",
      /* parameter_types */ "",
      /* return_type */ "V",
      /* super */ base_dex_method->get_class());
  marianatrench::redex::create_void_method(
      scope,
      "LUnrelated;",
      "log",
      /* parameter_types */ "",
      /* return_type */ "V",
      /* super */ base_dex_method->get_class());

  DexStore store("stores");
  store.add_classes(scope);
  auto context = test::make_context(store);

  auto overrides_for =
      [&](const std::unordered_set<const DexType*>& local_extends) {
        auto call_target = CallTarget::virtual_call(
            /* instruction */ nullptr,
            context.methods->get(base_dex_method),
            /* receiver_type */ base_dex_method->get_class(),
            &local_extends,
            *context.class_hierarchies,
            *context.overrides,
            CallTarget::CallKind::Normal,
            /* call_index */ 0);
        auto range = call_target.overrides();
        return std::unordered_set<const Method*>(range.begin(), range.end());
      };

  // A `LDefault;` receiver runs the inherited `LAbstract;.log`.
  EXPECT_EQ(
      overrides_for(
          {DexType::get_type("LDefault;"), DexType::get_type("LOther;")}),
      (std::unordered_set<const Method*>{
          context.methods->get(abstract_dex_method),
          context.methods->get(other_dex_method)}));

  // A `LDeep;` receiver runs its own override, not the shadowed one.
  EXPECT_EQ(
      overrides_for({DexType::get_type("LDeep;")}),
      (std::unordered_set<const Method*>{
          context.methods->get(deep_dex_method)}));
}

TEST_F(CallGraphTest, ArtificialCalleeStats) {
  Scope scope;
  create_object_class();

  marianatrench::redex::create_void_method(scope, "LUtil;", "call");
  marianatrench::redex::create_methods(
      scope,
      "LMainActivity$1;",
      {R"(
        (method (public) "LMainActivity$1;.method1:()V"
        (
          (load-param-object v0)
          (invoke-direct (v0) "Ljava/lang/Object;.<init>:()V")
          (return-void)
        ))
      )",
       R"(
        (method (public) "LMainActivity$1;.method2:()V"
        (
          (load-param-object v0)
          (invoke-direct (v0) "LUtil;.call:()V")
          (return-void)
        ))
    )"});
  marianatrench::redex::create_methods(scope, "LMainActivity$2;", {R"(
        (method (public) "LMainActivity$2;.method3:()V"
        (
          (load-param-object v0)
          (invoke-direct (v0) "Ljava/lang/Object;.<init>:()V")
          (return-void)
        ))
      )"});

  // When a method with no code (external method/abstract method) gets an
  // anonymous class as a callee, artificial calls to all of its methods are
  // created.
  // Assigning an anonymous class to a field also creates artificial callees.
  marianatrench::redex::create_void_method(
      scope,
      "LThing;",
      "method",
      /* parameter_types */ "LRunnable;",
      /* return_type */ "V",
      /* super */ nullptr,
      /* is_static */ true,
      /* is_private */ false,
      /* is_native */ false,
      /* is_abstract */ true);
  marianatrench::redex::create_method(scope, "LMainActivity;", R"(
    (method (public) "LMainActivity;.onCreate:()V"
     (
      (load-param-object v0)
      (new-instance "LMainActivity$1;")
      (move-result-pseudo-object v1)
      (invoke-static (v1) "LThing;.method:(LRunnable;)V")
      (invoke-static (v1) "LThing;.method:(LRunnable;)V")
      (new-instance "LMainActivity$2;")
      (move-result-pseudo-object v2)
      (invoke-static (v2) "LThing;.method:(LRunnable;)V")
      (invoke-static (v2) "LThing;.method:(LRunnable;)V")
      (iput-object v2 v0 "LMainActivity;.field:Ljava/jang/Object;")
      (return-void)
     )
    )
  )");
  DexStore store("stores");
  store.add_classes(scope);

  auto context = test::make_context(store);
  auto stats = context.call_graph->compute_stats(/* override_threshold */ 5);

  // 5 callsites with artificial callees: four invokes and one iput.
  // Histogram: [2, 2, 1, 1, 1]
  EXPECT_EQ(stats.artificial_callsites_stats.total, 5);
  EXPECT_DOUBLE_EQ(stats.artificial_callsites_stats.average, 7 / 5.0);
  EXPECT_EQ(stats.artificial_callsites_stats.p50, 1);
  EXPECT_EQ(stats.artificial_callsites_stats.p90, 2);
  EXPECT_EQ(stats.artificial_callsites_stats.p99, 2);
  EXPECT_EQ(stats.artificial_callsites_stats.min, 1);
  EXPECT_EQ(stats.artificial_callsites_stats.max, 2);
  EXPECT_DOUBLE_EQ(
      stats.artificial_callsites_stats.percentage_above_threshold, 0);
}

TEST_F(CallGraphTest, InterfaceSuperCallResolvesInTheInterface) {
  Scope scope;

  // `Greeter.super.greet()` in `Child extends Base implements Greeter` runs
  // `Greeter.greet`, not `Base.greet`.
  auto* dex_greeter_greet =
      marianatrench::redex::create_void_method(scope, "LGreeter;", "greet");
  make_interface(dex_greeter_greet->get_class());
  auto* dex_base_greet =
      marianatrench::redex::create_void_method(scope, "LBase;", "greet");
  auto* dex_method = marianatrench::redex::create_method(
      scope,
      "LChild;",
      R"(
        (method (public) "LChild;.run:()V"
         (
          (load-param-object v0)
          (invoke-super (v0) "LGreeter;.greet:()V")
          (return-void)
         )
        )
      )",
      /* super */ dex_base_greet->get_class());
  set_interfaces(dex_method->get_class(), {dex_greeter_greet->get_class()});

  DexStore store("stores");
  store.add_classes(scope);
  auto context = test::make_context(store);

  EXPECT_EQ(
      single_callee(context, dex_method),
      context.methods->get(dex_greeter_greet));
}

TEST_F(CallGraphTest, SuperCallResolvesToInheritedDefaultMethod) {
  Scope scope;
  create_object_class();

  // `super.greet()` in `Child extends Base`, where `Base implements Greeter`
  // and only inherits the default method `Greeter.greet`.
  auto* dex_greeter_greet =
      marianatrench::redex::create_void_method(scope, "LGreeter;", "greet");
  make_interface(dex_greeter_greet->get_class());
  auto* dex_base = marianatrench::redex::create_class(scope, "LBase;");
  set_interfaces(dex_base->get_type(), {dex_greeter_greet->get_class()});
  auto* dex_method = marianatrench::redex::create_method(
      scope,
      "LChild;",
      R"(
        (method (public) "LChild;.greet:()V"
         (
          (load-param-object v0)
          (invoke-super (v0) "LBase;.greet:()V")
          (return-void)
         )
        )
      )",
      /* super */ dex_base->get_type());

  DexStore store("stores");
  store.add_classes(scope);
  auto context = test::make_context(store);

  EXPECT_EQ(
      single_callee(context, dex_method),
      context.methods->get(dex_greeter_greet));
}

TEST_F(CallGraphTest, ReceiverTypeResolvesToMostSpecificDefaultMethod) {
  Scope scope;
  create_object_class();

  // `Loud extends Greeter` overrides the default method `greet`, and
  // `Base implements Loud`. A call to `Greeter.greet` on a `Base` runs
  // `Loud.greet`.
  auto* dex_greeter_greet =
      marianatrench::redex::create_void_method(scope, "LGreeter;", "greet");
  make_interface(dex_greeter_greet->get_class());
  auto* dex_loud_greet =
      marianatrench::redex::create_void_method(scope, "LLoud;", "greet");
  make_interface(dex_loud_greet->get_class());
  set_interfaces(dex_loud_greet->get_class(), {dex_greeter_greet->get_class()});
  auto* dex_base = marianatrench::redex::create_class(scope, "LBase;");
  set_interfaces(dex_base->get_type(), {dex_loud_greet->get_class()});
  auto* dex_method = marianatrench::redex::create_method(scope, "LCaller;", R"(
    (method (public static) "LCaller;.run:()V"
     (
      (new-instance "LBase;")
      (move-result-pseudo-object v0)
      (invoke-interface (v0) "LGreeter;.greet:()V")
      (return-void)
     )
    )
  )");

  DexStore store("stores");
  store.add_classes(scope);
  auto context = test::make_context(store);

  EXPECT_EQ(
      single_callee(context, dex_method), context.methods->get(dex_loud_greet));
}

TEST_F(CallGraphTest, UnknownTargetOnReceiverTypeStaysUnknown) {
  Scope scope;
  create_object_class();

  // `D extends Missing implements Known`, where `Missing` is not in the
  // program: a call to `Known.m` on a `D` runs whatever `Missing` declares or
  // inherits, which need not be `Known.m`.
  auto* dex_known_m =
      marianatrench::redex::create_void_method(scope, "LKnown;", "m");
  make_interface(dex_known_m->get_class());
  auto* dex_d = marianatrench::redex::create_class(
      scope, "LD;", DexType::make_type("LMissing;"));
  set_interfaces(dex_d->get_type(), {dex_known_m->get_class()});
  auto* dex_method = marianatrench::redex::create_method(scope, "LCaller;", R"(
    (method (public static) "LCaller;.run:()V"
     (
      (new-instance "LD;")
      (move-result-pseudo-object v0)
      (invoke-interface (v0) "LKnown;.m:()V")
      (return-void)
     )
    )
  )");

  DexStore store("stores");
  store.add_classes(scope);
  auto context = test::make_context(store);

  // The target stays unknown, but `Known.m` is one of the methods the call may
  // run.
  auto callees = context.call_graph->callees(context.methods->get(dex_method));
  ASSERT_EQ(callees.size(), 1);
  const auto& call_target = callees.front();
  EXPECT_FALSE(call_target.resolved());
  ASSERT_TRUE(call_target.is_virtual());
  auto overrides = call_target.overrides();
  EXPECT_EQ(
      std::vector<const Method*>(overrides.begin(), overrides.end()),
      std::vector<const Method*>{context.methods->get(dex_known_m)});
}

TEST_F(CallGraphTest, ReceiverTypeOutsideTheReferencedTypeResolvesReference) {
  Scope scope;
  create_object_class();

  // `A` and `B` extend `Base` and implement `Greeter`, but `Base` does not.
  // `Base` implements `Polite`, whose default `greet` `Greeter` overrides. The
  // receiver's inferred type, the join `Base`, does not determine which
  // `greet` runs: a lookup on `Base` finds `Polite.greet`, which neither an
  // `A` nor a `B` runs. The call resolves through the reference.
  auto* dex_polite_greet =
      marianatrench::redex::create_void_method(scope, "LPolite;", "greet");
  make_interface(dex_polite_greet->get_class());
  auto* dex_greeter_greet =
      marianatrench::redex::create_void_method(scope, "LGreeter;", "greet");
  make_interface(dex_greeter_greet->get_class());
  set_interfaces(
      dex_greeter_greet->get_class(), {dex_polite_greet->get_class()});
  auto* dex_base = marianatrench::redex::create_class(scope, "LBase;");
  set_interfaces(dex_base->get_type(), {dex_polite_greet->get_class()});
  auto* dex_a =
      marianatrench::redex::create_class(scope, "LA;", dex_base->get_type());
  set_interfaces(dex_a->get_type(), {dex_greeter_greet->get_class()});
  auto* dex_b =
      marianatrench::redex::create_class(scope, "LB;", dex_base->get_type());
  set_interfaces(dex_b->get_type(), {dex_greeter_greet->get_class()});
  auto* dex_method = marianatrench::redex::create_method(scope, "LCaller;", R"(
    (method (public static) "LCaller;.run:(Z)V"
     (
      (load-param v1)
      (if-eqz v1 :else)
      (new-instance "LA;")
      (move-result-pseudo-object v0)
      (goto :join)
      (:else)
      (new-instance "LB;")
      (move-result-pseudo-object v0)
      (:join)
      (invoke-interface (v0) "LGreeter;.greet:()V")
      (return-void)
     )
    )
  )");

  DexStore store("stores");
  store.add_classes(scope);
  auto context = test::make_context(store);

  const IRInstruction* invoke = nullptr;
  for (const auto& entry :
       cfg::InstructionIterable(dex_method->get_code()->cfg())) {
    if (opcode::is_a_method_invoke(entry.insn->opcode())) {
      invoke = entry.insn;
    }
  }
  ASSERT_NE(invoke, nullptr);
  EXPECT_EQ(
      context.types->receiver_type(context.methods->get(dex_method), invoke),
      dex_base->get_type());
  EXPECT_EQ(
      single_callee(context, dex_method),
      context.methods->get(dex_greeter_greet));
}

TEST_F(CallGraphTest, ReceiverTypeKeepsInheritedClassMethod) {
  Scope scope;
  create_object_class();

  // `Child extends Counter`, `Counter extends Missing`, where `Missing` is not
  // in the input and implements the external `Listener`. No known supertype
  // shows that a `Child` is a `Listener`, but every `Child` that receives
  // `Listener.onEvent` runs `Counter.onEvent`: a method of the class chain
  // runs ahead of any default method.
  auto* dex_listener_on_event = marianatrench::redex::create_void_method(
      scope,
      "LListener;",
      "onEvent",
      /* parameter_types */ "",
      /* return_type */ "V",
      /* super */ nullptr,
      /* is_static */ false,
      /* is_private */ false,
      /* is_native */ false,
      /* is_abstract */ true);
  auto* listener_class = type_class(dex_listener_on_event->get_class());
  listener_class->set_access(ACC_PUBLIC | ACC_INTERFACE | ACC_ABSTRACT);
  listener_class->set_external();
  auto* dex_counter_on_event = marianatrench::redex::create_void_method(
      scope,
      "LCounter;",
      "onEvent",
      /* parameter_types */ "",
      /* return_type */ "V",
      /* super */ DexType::make_type("LMissing;"));
  auto* dex_child = marianatrench::redex::create_class(
      scope, "LChild;", dex_counter_on_event->get_class());
  auto* dex_method = marianatrench::redex::create_method(scope, "LCaller;", R"(
    (method (public static) "LCaller;.run:(LChild;)V"
     (
      (load-param-object v0)
      (invoke-interface (v0) "LListener;.onEvent:()V")
      (return-void)
     )
    )
  )");

  DexStore store("stores");
  store.add_classes(scope);
  auto context = test::make_context(store);

  const IRInstruction* invoke = nullptr;
  for (const auto& entry :
       cfg::InstructionIterable(dex_method->get_code()->cfg())) {
    if (opcode::is_a_method_invoke(entry.insn->opcode())) {
      invoke = entry.insn;
    }
  }
  ASSERT_NE(invoke, nullptr);
  ASSERT_EQ(
      context.types->receiver_type(context.methods->get(dex_method), invoke),
      dex_child->get_type());
  EXPECT_EQ(
      single_callee(context, dex_method),
      context.methods->get(dex_counter_on_event));
}

TEST_F(CallGraphTest, ObjectMethodOnInterfaceReceiverKeepsObjectMethod) {
  Scope scope;
  create_object_class();
  scope.push_back(type_class(type::java_lang_Object()));

  // `Trait` does not redeclare `hashCode`, so a lookup on it finds nothing.
  // A call to `Object.hashCode` on a `Trait` still runs `Object.hashCode` or
  // an override of it, ahead of any interface method: only `Impl.hashCode`,
  // not `Other.hashCode`, overrides it in a class that implements `Trait`.
  auto* dex_trait = marianatrench::redex::create_class(scope, "LTrait;");
  make_interface(dex_trait->get_type());
  auto* dex_impl_hash_code =
      marianatrench::redex::create_method(scope, "LImpl;", R"(
    (method (public) "LImpl;.hashCode:()I"
     (
      (const v0 1)
      (return v0)
     )
    )
  )");
  set_interfaces(dex_impl_hash_code->get_class(), {dex_trait->get_type()});
  marianatrench::redex::create_method(scope, "LOther;", R"(
    (method (public) "LOther;.hashCode:()I"
     (
      (const v0 2)
      (return v0)
     )
    )
  )");
  auto* dex_method = marianatrench::redex::create_method(scope, "LCaller;", R"(
    (method (public static) "LCaller;.run:(LTrait;)I"
     (
      (load-param-object v0)
      (invoke-virtual (v0) "Ljava/lang/Object;.hashCode:()I")
      (move-result v1)
      (return v1)
     )
    )
  )");

  DexStore store("stores");
  store.add_classes(scope);
  auto context = test::make_context(store);

  auto callees = context.call_graph->callees(context.methods->get(dex_method));
  ASSERT_EQ(callees.size(), 1);
  const auto& call_target = callees.front();
  ASSERT_TRUE(call_target.resolved());
  ASSERT_TRUE(call_target.is_virtual());
  EXPECT_EQ(
      call_target.resolved_base_callee(),
      context.methods->get(
          DexMethod::get_method("Ljava/lang/Object;.hashCode:()I")->as_def()));
  auto overrides = call_target.overrides();
  EXPECT_EQ(
      std::vector<const Method*>(overrides.begin(), overrides.end()),
      std::vector<const Method*>{context.methods->get(dex_impl_hash_code)});
}

TEST_F(CallGraphTest, ObjectMethodOnInterfaceReceiverKeepsInheritedOverride) {
  Scope scope;
  create_object_class();
  scope.push_back(type_class(type::java_lang_Object()));

  // `Impl extends Base implements Trait`, and `Base`, which does not implement
  // `Trait`, overrides `hashCode`. A call to `Object.hashCode` on a `Trait`
  // may run `Base.hashCode`, which an `Impl` inherits, but not
  // `Other.hashCode`.
  auto* dex_trait = marianatrench::redex::create_class(scope, "LTrait;");
  make_interface(dex_trait->get_type());
  auto* dex_base_hash_code =
      marianatrench::redex::create_method(scope, "LBase;", R"(
    (method (public) "LBase;.hashCode:()I"
     (
      (const v0 1)
      (return v0)
     )
    )
  )");
  auto* dex_impl = marianatrench::redex::create_class(
      scope, "LImpl;", dex_base_hash_code->get_class());
  set_interfaces(dex_impl->get_type(), {dex_trait->get_type()});
  marianatrench::redex::create_method(scope, "LOther;", R"(
    (method (public) "LOther;.hashCode:()I"
     (
      (const v0 2)
      (return v0)
     )
    )
  )");
  auto* dex_method = marianatrench::redex::create_method(scope, "LCaller;", R"(
    (method (public static) "LCaller;.run:(LTrait;)I"
     (
      (load-param-object v0)
      (invoke-virtual (v0) "Ljava/lang/Object;.hashCode:()I")
      (move-result v1)
      (return v1)
     )
    )
  )");

  DexStore store("stores");
  store.add_classes(scope);
  auto context = test::make_context(store);

  auto callees = context.call_graph->callees(context.methods->get(dex_method));
  ASSERT_EQ(callees.size(), 1);
  const auto& call_target = callees.front();
  ASSERT_TRUE(call_target.resolved());
  ASSERT_TRUE(call_target.is_virtual());
  auto overrides = call_target.overrides();
  EXPECT_EQ(
      std::vector<const Method*>(overrides.begin(), overrides.end()),
      std::vector<const Method*>{context.methods->get(dex_base_hash_code)});
}

TEST_F(CallGraphTest, ReceiverTypeKeepsInheritedObjectMethod) {
  Scope scope;
  create_object_class();
  scope.push_back(type_class(type::java_lang_Object()));

  // `Counter implements Named` inherits `Object.toString`, which implements
  // `Named.toString`. `Object` is in the input, as it is with an SDK jar. A
  // call on a `Named` may run `Object.toString`.
  auto* dex_named_to_string = marianatrench::redex::create_void_method(
      scope,
      "LNamed;",
      "toString",
      /* parameter_types */ "",
      /* return_type */ "Ljava/lang/String;",
      /* super */ nullptr,
      /* is_static */ false,
      /* is_private */ false,
      /* is_native */ false,
      /* is_abstract */ true);
  make_interface(dex_named_to_string->get_class());
  auto* dex_counter = marianatrench::redex::create_class(scope, "LCounter;");
  set_interfaces(dex_counter->get_type(), {dex_named_to_string->get_class()});
  auto* dex_method = marianatrench::redex::create_method(scope, "LCaller;", R"(
    (method (public static) "LCaller;.run:(LNamed;)V"
     (
      (load-param-object v0)
      (invoke-interface (v0) "LNamed;.toString:()Ljava/lang/String;")
      (return-void)
     )
    )
  )");

  DexStore store("stores");
  store.add_classes(scope);
  auto context = test::make_context(store);

  auto callees = context.call_graph->callees(context.methods->get(dex_method));
  ASSERT_EQ(callees.size(), 1);
  const auto& call_target = callees.front();
  ASSERT_TRUE(call_target.is_virtual());
  const auto* object_to_string = context.methods->get(
      DexMethod::get_method("Ljava/lang/Object;.toString:()Ljava/lang/String;")
          ->as_def());
  auto overrides = call_target.overrides();
  EXPECT_NE(
      std::find(overrides.begin(), overrides.end(), object_to_string),
      overrides.end());
}

} // namespace marianatrench
