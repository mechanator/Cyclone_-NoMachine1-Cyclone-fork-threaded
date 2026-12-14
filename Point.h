#ifndef POINTH
#define POINTH

#include "Int.h"

class Point {
public:
  Point() {}

  Point(const Point &p) {
    x.Set(const_cast<Int *>(&p.x));
    y.Set(const_cast<Int *>(&p.y));
    z.Set(const_cast<Int *>(&p.z));
  }

  Point(Int *cx, Int *cy, Int *cz) {
    x.Set(cx);
    y.Set(cy);
    z.Set(cz);
  }

  Point(Int *cx, Int *cz) {
    x.Set(cx);
    z.Set(cz);
  }

  ~Point() {}

  inline bool isZero() {
    return x.IsZero() && y.IsZero();
  }

  inline bool equals(Point &p) {
    return x.IsEqual(&p.x) && y.IsEqual(&p.y) && z.IsEqual(&p.z);
  }

  inline void Set(Point &p) {
    x.Set(&p.x);
    y.Set(&p.y);
    z.Set(&p.z);
  }

  inline void Set(Int *cx, Int *cy, Int *cz) {
    x.Set(cx);
    y.Set(cy);
    z.Set(cz);
  }

  inline void Clear() {
    x.SetInt32(0);
    y.SetInt32(0);
    z.SetInt32(0);
  }

  inline void Reduce() {
    Int i(&z);
    i.ModInv();
    x.ModMul(&x, &i);
    y.ModMul(&y, &i);
    z.SetInt32(1);
  }

  Int x;
  Int y;
  Int z;
};

#endif // POINTH
