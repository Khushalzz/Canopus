local function counter(start)
  local n = start
  return function(d) n = n + d; return n end
end
local c = counter(10)
local mt = { __add = function(a, b) return setmetatable({ v = a.v + b.v }, getmetatable(a)) end }
local a = setmetatable({ v = c(5) }, mt)
local b = setmetatable({ v = c(7) }, mt)
print((a + b).v, c(-2))
