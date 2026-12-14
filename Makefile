SHELL      := /bin/bash
.ONESHELL:

CXX        ?= g++
CXXFLAGS   := -m64 -std=c++17 -O3 -Wall -Wextra \
              -Wno-write-strings -Wno-unused-variable -Wno-deprecated-copy \
              -Wno-unused-parameter -Wno-sign-compare -Wno-strict-aliasing \
              -Wno-unused-but-set-variable \
              -march=native -mtune=native -funroll-loops -ftree-vectorize \
              -fstrict-aliasing -fno-semantic-interposition -fipa-ra -flto \
              -fopenmp -mavx2 -mbmi2 -madx -I.

SRCS       := \
	Int.cpp \
	IntMod.cpp \
	SECP256K1.cpp \
	Cyclone.cpp

HEADERS    := \
	Int.h \
	Point.h \
	SECP256K1.h \
	SecpField256.h \
	Hash160Avx2.h

OBJDIR     := .build
TARGET     := Cyclone

.PHONY: all clean $(TARGET)

all: $(TARGET)

$(TARGET):
	@draw_bar() {
		local pct=$$1
		(( pct < 0 )) && pct=0
		(( pct > 100 )) && pct=100
		local filled=$$(( 50 * pct / 100 ))
		local empty=$$(( 50 - filled ))
		local bar="" i
		for (( i = 0; i < filled; i++ )); do bar+="█"; done
		for (( i = 0; i < empty;  i++ )); do bar+="░"; done
		printf "\r%s %d%%   " "$$bar" "$$pct"
	}
	print_build_errors() {
		local logfile="$$1"
		local step="$$2"
		local code="$$3"
		printf "\n"
		awk -v step="$$step" -v code="$$code" '
		/^[0-9]+ errors? detected in the compilation of/ { next }
		/^compilation terminated\./ { next }
		/^[ \t]*[0-9]*[ \t]*\|/ { next }
		/^[ \t]*[^ \t]+:[0-9]+:([0-9]+:)?[ \t]*note:/ { next }
		{
			line = $$0
			sub(/\r$$/, "", line)
			low = tolower(line)
			if (low ~ /^collect2: error: ld returned/) {
				fallback[++fb_n] = line
				next
			}
			if (low ~ /(^|[:; \t])(fatal )?error([ \t:#]|$$)/ ||
			    low ~ /undefined reference to/ ||
			    low ~ /multiple definition of/ ||
			    low ~ /cannot find -l/ ||
			    low ~ /no such file or directory/) {
				sub(/^[ \t]+/, "", line)
				sub(/: fatal error:[ \t]*/, ": ", line)
				sub(/: error( #[0-9]+)?:[ \t]*/, ": ", line)
				sub(/;[ \t]*error[ \t]*:[ \t]*/, ": ", line)
				print "Error: " line
				found++
			} else if (line ~ /[^ \t]/) {
				other[++ot_n] = line
			}
		}
		END {
			if (!found) {
				if (fb_n > 0) {
					for (i = 1; i <= fb_n; i++) {
						line = fallback[i]
						sub(/^collect2: error:[ \t]*/, "", line)
						print "Error: " line
					}
				} else if (ot_n > 0) {
					max = (ot_n < 5) ? ot_n : 5
					for (i = 1; i <= max; i++) print "Error: " other[i]
				} else {
					print "Error: Build failed at " step " (exit code " code ")"
				}
			}
		}
		' "$$logfile"
	}
	errlog=$$(mktemp 2>/dev/null || echo ".build_err.tmp")
	trap 'rm -f "$$errlog"' EXIT INT TERM
	errors=()
	cur_pct=0
	draw_bar "$$cur_pct"
	cur_pct=5
	draw_bar "$$cur_pct"
	if ! command -v "$(CXX)" >/dev/null 2>&1; then
		errors+=("C++ compiler '$(CXX)' not found")
	fi
	cur_pct=12
	draw_bar "$$cur_pct"
	for f in $(HEADERS) $(SRCS); do
		if [ ! -f "$$f" ]; then
			errors+=("$$f is missing")
		fi
	done
	if (( $${#errors[@]} > 0 )); then
		printf "\n"
		for e in "$${errors[@]}"; do
			printf "Error: %s\n" "$$e"
		done
		exit 1
	fi
	mkdir -p "$(OBJDIR)"
	objs=()
	need_link=0
	src_list=($(SRCS))
	total_srcs=$${#src_list[@]}
	idx=0
	for src in "$${src_list[@]}"; do
		base="$${src%.*}"
		obj="$(OBJDIR)/$$base.o"
		objs+=("$$obj")
		need_obj=0
		if [ ! -f "$$obj" ] || [ "$$src" -nt "$$obj" ] || [ "Makefile" -nt "$$obj" ]; then
			need_obj=1
		else
			for h in $(HEADERS); do
				if [ "$$h" -nt "$$obj" ]; then need_obj=1; break; fi
			done
		fi
		if (( need_obj )); then
			need_link=1
			> "$$errlog"
			"$(CXX)" $(CXXFLAGS) -c "$$src" -o "$$obj" >"$$errlog" 2>&1
			rc=$$?
			if (( rc != 0 )); then
				print_build_errors "$$errlog" "$$src" "$$rc"
				exit "$$rc"
			fi
		fi
		idx=$$(( idx + 1 ))
		cur_pct=$$(( 12 + (78 * idx / total_srcs) ))
		draw_bar "$$cur_pct"
	done
	cur_pct=92
	draw_bar "$$cur_pct"
	if [ ! -f "$(TARGET)" ]; then need_link=1; fi
	if (( ! need_link )); then
		for obj in "$${objs[@]}"; do
			if [ "$$obj" -nt "$(TARGET)" ]; then need_link=1; break; fi
		done
	fi
	if (( need_link )); then
		cur_pct=95
		draw_bar "$$cur_pct"
		> "$$errlog"
		"$(CXX)" $(CXXFLAGS) -o "$(TARGET)" "$${objs[@]}" >"$$errlog" 2>&1
		rc=$$?
		if (( rc != 0 )); then
			print_build_errors "$$errlog" "link" "$$rc"
			exit "$$rc"
		fi
		chmod +x "$(TARGET)"
	fi
	cur_pct=100
	draw_bar "$$cur_pct"
	printf "\nDone! Built $(TARGET).\n"

clean:
	rm -rf $(TARGET) $(OBJDIR) *.o *.obj *.log
