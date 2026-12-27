local co = coroutine.create(function()
  for i = 1, 5 do coroutine.yield(i * i) end
end)
local out = {}
while true do
  local ok, v = coroutine.resume(co)
  if not ok or v == nil then break end
  out[#out + 1] = v
end
local ok2, err2 = xpcall(function() error("boom") end, function(m) return "CAUGHT:" .. m end)
print(table.concat(out, ","), ok2, err2)
