PROFILE ?= debug
out := ../target/$(PROFILE)
manager_cpp := main.cpp manager.cpp operations.cpp system_apps.cpp managed_apps.cpp personal_services.cpp ops_json.cpp

.PHONY: all manager-test operations-test check-workspace-manager check-live-filechooser-manager check-live-grants-manager check-personal-services-manager bundle-release-sources
all: $(out)/bundle-manager
manager-test: $(out)/manager-test
operations-test: $(out)/operations-test
check-workspace-manager: $(out)/workspace-manager-test
	sh tests/workspace_manager.sh "$<"
check-live-filechooser-manager: $(out)/live-filechooser-manager-test
	sh tests/live_filechooser_manager.sh "$<"
check-live-grants-manager: $(out)/live-grants-manager-test
	sh tests/live_grants_manager.sh "$<"

check-personal-services-manager: $(out)/personal-services-manager-test
	sh tests/personal_services.sh "$<"

# Fixed source list for the dedicated, fresh release build. The existing
# developer recipes below keep their flags, targets and output semantics.
bundle-release-sources:
	@printf '%s\n' $(manager_cpp)

$(out)/bundle-manager: $(manager_cpp) manager.h operations.h system_apps.h managed_apps.h personal_services.h ops_json.h
$(out)/manager-test: ../tests/gui/manager.cpp manager.cpp manager.h system_apps.cpp system_apps.h ops_json.cpp ops_json.h
$(out)/operations-test: ../tests/gui/operations.cpp operations.cpp operations.h ops_json.cpp ops_json.h
$(out)/workspace-manager-test: tests/workspace_manager.cpp manager.cpp manager.h system_apps.cpp system_apps.h ops_json.cpp ops_json.h
$(out)/live-filechooser-manager-test: tests/live_filechooser_manager.cpp manager.cpp manager.h system_apps.cpp system_apps.h ops_json.cpp ops_json.h
$(out)/live-grants-manager-test: tests/live_grants_manager.cpp manager.cpp manager.h system_apps.cpp system_apps.h ops_json.cpp ops_json.h
$(out)/personal-services-manager-test: tests/personal_services.cpp personal_services.cpp personal_services.h
$(out)/personal-services-manager-test $(out)/live-grants-manager-test $(out)/live-filechooser-manager-test $(out)/workspace-manager-test $(out)/manager-test $(out)/operations-test: extra_qt := Qt6Test

$(out)/bundle-manager $(out)/manager-test $(out)/operations-test $(out)/workspace-manager-test $(out)/live-filechooser-manager-test $(out)/live-grants-manager-test $(out)/personal-services-manager-test: Makefile
	mkdir -p "$(@D)"
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -std=c++17 -fPIC -I. -I.. $(filter %.cpp,$^) \
		$(LDFLAGS) -o "$@" $$(pkg-config --cflags --libs Qt6Widgets $(extra_qt)) $(LDLIBS)
