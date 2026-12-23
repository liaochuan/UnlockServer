using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.Serialization.Json;
using UnlockServer.Models;

namespace UnlockServer.Services
{
    /// <summary>
    /// 设备列表持久化：写入失败必须返回 false 并给出不含敏感内容的异常类型，
    /// 由 ConfigService.SaveSettings/MainViewModel 显式感知，不再吞掉错误。
    /// 设备列表只含 BoundDevice 的 Address/Name 等字段，不包含任何手机配对密钥。
    /// </summary>
    public static class DeviceStore
    {
        public static bool TrySave(string path, List<BoundDevice> devices, out string error)
        {
            error = "";
            if (string.IsNullOrWhiteSpace(path))
            {
                error = "设备列表路径为空";
                return false;
            }

            string tempPath = null;
            try
            {
                var serializer = new DataContractJsonSerializer(typeof(List<BoundDevice>));
                byte[] bytes;
                using (var stream = new MemoryStream())
                {
                    serializer.WriteObject(stream, devices ?? new List<BoundDevice>());
                    bytes = stream.ToArray();
                }

                tempPath = path + ".tmp";
                File.WriteAllBytes(tempPath, bytes);
                if (File.Exists(path))
                    File.Replace(tempPath, path, null);
                else
                    File.Move(tempPath, path);
                tempPath = null;
                return true;
            }
            catch (Exception ex)
            {
                error = ex.GetType().Name;
                return false;
            }
            finally
            {
                if (tempPath != null)
                {
                    try { if (File.Exists(tempPath)) File.Delete(tempPath); } catch { }
                }
            }
        }
    }
}
