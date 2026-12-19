PROFILE ?= debug
out := ../target/$(PROFILE)

.PHONY: all manager-test
all: $(out)/bundle-manager
manager-test: $(out)/manager-test

$(out)/bundle-manager: main.cpp
$(out)/manager-test: ../tests/gui/manager.cpp
$(out)/manager-test: extra_qt := Qt6Test

$(out)/bundle-manager $(out)/manager-test: manager.cpp manager.h Makefile
	mkdir -p "$(@D)"
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -std=c++17 -fPIC -I. -I.. $(filter %.cpp,$^) \
		$(LDFLAGS) -o "$@" $$(pkg-config --cflags --libs Qt6Widgets $(extra_qt)) $(LDLIBS)
