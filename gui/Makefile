PROFILE ?= debug
out := ../target/$(PROFILE)
obj := $(out)/gui-objects
manager_cpp := main.cpp manager.cpp operations.cpp system_apps.cpp managed_apps.cpp ops_json.cpp
manager_obj := $(patsubst %.cpp,$(obj)/manager/%.o,$(manager_cpp))
test_common := $(addprefix $(obj)/test/,manager.o system_apps.o ops_json.o)
manager_test_obj := $(obj)/test/external/manager.o $(test_common)
operations_test_obj := $(obj)/test/external/operations.o $(addprefix $(obj)/test/,operations.o ops_json.o)
workspace_test_obj := $(obj)/test/fixtures/workspace_manager.o $(test_common)
live_filechooser_test_obj := $(obj)/test/fixtures/live_filechooser_manager.o $(test_common)
live_grants_test_obj := $(obj)/test/fixtures/live_grants_manager.o $(test_common)
objects := $(sort $(manager_obj) $(manager_test_obj) $(operations_test_obj) $(workspace_test_obj) $(live_filechooser_test_obj) $(live_grants_test_obj))

.DELETE_ON_ERROR:
.PHONY: all manager-test operations-test workspace-manager-test live-filechooser-manager-test live-grants-manager-test check-workspace-manager check-live-filechooser-manager check-live-grants-manager bundle-release-sources FORCE
all: $(out)/bundle-manager
manager-test: $(out)/manager-test
operations-test: $(out)/operations-test
workspace-manager-test: $(out)/workspace-manager-test
live-filechooser-manager-test: $(out)/live-filechooser-manager-test
live-grants-manager-test: $(out)/live-grants-manager-test
check-workspace-manager: $(out)/workspace-manager-test
	sh tests/workspace_manager.sh "$<"
check-live-filechooser-manager: $(out)/live-filechooser-manager-test
	sh tests/live_filechooser_manager.sh "$<"
check-live-grants-manager: $(out)/live-grants-manager-test
	sh tests/live_grants_manager.sh "$<"

# Fixed source list for the dedicated, fresh release build.
bundle-release-sources:
	@printf '%s\n' $(manager_cpp)

# Qt6Test adds compile definitions/include paths. Keep production and test
# objects separate, but share the latter across distinct fixture entry points.
# Compile jobs can run in parallel; check-* remains the explicit fixture runner.
$(obj)/manager/%.o: %.cpp $(obj)/manager/flags Makefile
	$(COMPILE_GUI)
$(obj)/test/%.o: %.cpp $(obj)/test/flags Makefile
	$(COMPILE_GUI)
$(obj)/test/external/%.o: ../tests/gui/%.cpp $(obj)/test/flags Makefile
	$(COMPILE_GUI)
$(obj)/test/fixtures/%.o: tests/%.cpp $(obj)/test/flags Makefile
	$(COMPILE_GUI)

$(obj)/test/flags $(filter $(obj)/test/%,$(objects)): extra_qt := Qt6Test

# Changing a compiler, flags or Qt pkg-config options must invalidate reused
# objects. Preserve the stamp's timestamp on ordinary no-op invocations.
quote = '$(subst ','"'"',$(1))'
$(obj)/manager/flags $(obj)/test/flags: FORCE
	@set -eu; mkdir -p "$(@D)"; tmp=$$(mktemp "$@.XXXXXXXX"); \
		trap 'rm -f -- "$$tmp"' EXIT HUP INT TERM; \
		{ printf '%s\n' $(call quote,$(CXX)) $(call quote,$(CPPFLAGS)) $(call quote,$(CXXFLAGS)) $(call quote,$(LDFLAGS)) $(call quote,$(LDLIBS)); \
		  pkg-config --cflags --libs Qt6Widgets $(extra_qt); } > "$$tmp"; \
		if ! cmp -s "$$tmp" "$@"; then mv -f -- "$$tmp" "$@"; fi

define COMPILE_GUI
	mkdir -p "$(@D)"
	set -e; qt_cflags=$$(pkg-config --cflags Qt6Widgets $(extra_qt)); \
		$(CXX) $(CPPFLAGS) $(CXXFLAGS) -std=c++17 -fPIC -I. -I.. \
		$$qt_cflags -MMD -MP -MF "$(@:.o=.d)" -c "$<" -o "$@"
endef

$(out)/bundle-manager: $(manager_obj)
$(out)/manager-test: $(manager_test_obj)
$(out)/operations-test: $(operations_test_obj)
$(out)/workspace-manager-test: $(workspace_test_obj)
$(out)/live-filechooser-manager-test: $(live_filechooser_test_obj)
$(out)/live-grants-manager-test: $(live_grants_test_obj)
$(out)/live-grants-manager-test $(out)/live-filechooser-manager-test $(out)/workspace-manager-test $(out)/manager-test $(out)/operations-test: extra_qt := Qt6Test

$(out)/bundle-manager $(out)/manager-test $(out)/operations-test $(out)/workspace-manager-test $(out)/live-filechooser-manager-test $(out)/live-grants-manager-test: Makefile
	mkdir -p "$(@D)"
	set -e; qt_flags=$$(pkg-config --cflags --libs Qt6Widgets $(extra_qt)); \
		$(CXX) $(CPPFLAGS) $(CXXFLAGS) -std=c++17 -fPIC -I. -I.. $(filter %.o,$^) \
		$(LDFLAGS) -o "$@" $$qt_flags $(LDLIBS)

-include $(objects:.o=.d)
