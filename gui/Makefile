PROFILE ?= debug
out := ../target/$(PROFILE)
manager_cpp := main.cpp manager.cpp operations.cpp system_apps.cpp managed_apps.cpp ops_json.cpp

.PHONY: all manager-test operations-test bundle-release-sources
all: $(out)/bundle-manager
manager-test: $(out)/manager-test
operations-test: $(out)/operations-test

# Fixed source list for the dedicated, fresh release build. The existing
# developer recipes below keep their flags, targets and output semantics.
bundle-release-sources:
	@printf '%s\n' $(manager_cpp)

$(out)/bundle-manager: $(manager_cpp) manager.h operations.h system_apps.h managed_apps.h ops_json.h
$(out)/manager-test: ../tests/gui/manager.cpp manager.cpp manager.h system_apps.cpp system_apps.h ops_json.cpp ops_json.h
$(out)/operations-test: ../tests/gui/operations.cpp operations.cpp operations.h ops_json.cpp ops_json.h
$(out)/manager-test $(out)/operations-test: extra_qt := Qt6Test

$(out)/bundle-manager $(out)/manager-test $(out)/operations-test: Makefile
	mkdir -p "$(@D)"
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -std=c++17 -fPIC -I. -I.. $(filter %.cpp,$^) \
		$(LDFLAGS) -o "$@" $$(pkg-config --cflags --libs Qt6Widgets $(extra_qt)) $(LDLIBS)
