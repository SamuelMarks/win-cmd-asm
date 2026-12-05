# frozen_string_literal: true

# @file ci/win_bento_ci.rb
# @brief Host Wine & ../bento Vagrant Windows guest verifier for win-cmd-asm.
# @description
#   1. Executes built IA-32 (WINCMD32.EXE) and x86-64 (WINCMD64.EXE) binaries across
#      NASM, FASM, and JWasm under Host Wine when available.
#   2. Discovers registered Bento Windows Vagrant boxes (e.g. bento/windows-11),
#      boots an isolated QEMU/Vagrant guest, uploads native ARM64, IA-32, and x86-64
#      shells & utilities over SSH, verifies live execution on Windows, and halts cleanly.

require "fileutils"
require "open3"
require "rbconfig"
require "socket"
require "tmpdir"

module WinCmdWinBentoCI
  BS = 92.chr.freeze
  LF = 10.chr.freeze

  module_function

  def find_free_port(host = "127.0.0.1", preferred = 28_122)
    server = TCPServer.new(host, preferred)
    port = server.addr[1]
    server.close
    port
  rescue Errno::EADDRINUSE, Errno::EACCES
    server = TCPServer.new(host, 0)
    port = server.addr[1]
    server.close
    port
  end

  def which(cmd)
    ENV["PATH"].to_s.split(File::PATH_SEPARATOR).each do |dir|
      cand = File.join(dir, cmd)
      return cand if File.executable?(cand) && !File.directory?(cand)
      cand_exe = File.join(dir, "#{cmd}.exe")
      return cand_exe if File.file?(cand_exe)
    end
    nil
  end

  def verify_host_wine!(build_dir)
    wine_bin = which("wine")
    unless wine_bin
      puts "[win-bento] Host wine not installed; skipping Wine pre-check."
      return
    end

    %w[nasm fasm jwasm].each do |tc|
      [
        ["x86_32", "WINCMD32.EXE", "WINCMD32"],
        ["x86_64", "WINCMD64.EXE", "WINCMD64"]
      ].each do |arch, exe_name, tag|
        exe = File.join(build_dir, tc, arch, exe_name)
        next unless File.file?(exe)

        env = { "WINEDEBUG" => "-all" }
        out, err, st = Open3.capture3(env, wine_bin, exe, "/C", "VER & SET /A R=7*6")
        combined = "#{out}#{LF}#{err}"
        unless st.success? && combined.include?(tag) && combined.include?("42")
          raise "[win-bento] Wine check failed for #{exe} (rc=#{st.exitstatus}): #{combined}"
        end
        puts "[win-bento][wine] #{tc}/#{arch}/#{exe_name} -> PASS"
      end
    end
  end

  def registered_windows_boxes
    return [] unless which("vagrant")

    out, _err, st = Open3.capture3("vagrant", "box", "list")
    return [] unless st.success?

    out.lines.map do |line|
      name = line.split.first.to_s.strip
      name if name.start_with?("bento/windows-") && line.include?("qemu")
    end.compact.uniq
  end

  def parse_ssh_config(ssh_cfg_text)
    opts = {}
    ssh_cfg_text.each_line do |line|
      parts = line.strip.split(" ", 2)
      next unless parts.length == 2

      val = parts[1].strip
      val = val[1..-2] if val.start_with?('"') && val.end_with?('"')
      opts[parts[0].downcase] = val
    end
    opts
  end

  def ssh_base_args(ssh_opts)
    host = ssh_opts.fetch("hostname", "127.0.0.1")
    port = ssh_opts.fetch("port", "22")
    user = ssh_opts.fetch("user", "vagrant")
    key = ssh_opts["identityfile"]
    common = [
      "-o", "StrictHostKeyChecking=no",
      "-o", "UserKnownHostsFile=/dev/null",
      "-o", "LogLevel=ERROR",
      "-o", "BatchMode=yes",
      "-o", "ConnectTimeout=15",
      "-o", "PubkeyAcceptedKeyTypes=+ssh-rsa",
      "-o", "HostKeyAlgorithms=+ssh-rsa"
    ]
    common += ["-i", key] if key && File.file?(key)
    [common, port, "#{user}@#{host}"]
  end

  def scp_upload!(ssh_opts, local_path, remote_win_path)
    common, port, target = ssh_base_args(ssh_opts)
    scp_target = "#{target}:#{remote_win_path.tr(BS, '/')}"
    out, err, st = Open3.capture3("scp", "-P", port, *common, local_path, scp_target)
    raise "scp failed for #{local_path} -> #{scp_target}: #{out}#{LF}#{err}" unless st.success?
  end

  def ssh_exec!(ssh_opts, remote_cmd, expected_substr = nil)
    common, port, target = ssh_base_args(ssh_opts)
    out, err, st = Open3.capture3("ssh", "-p", port, *common, target, remote_cmd)
    combined = "#{out}#{LF}#{err}"
    puts "[win-bento][guest] #{remote_cmd} -> rc=#{st.exitstatus}"
    puts out.strip unless out.strip.empty?
    raise "Guest command failed (rc=#{st.exitstatus}): #{remote_cmd}#{LF}#{combined}" unless st.success?

    if expected_substr && !combined.upcase.include?(expected_substr.upcase)
      raise "Expected '#{expected_substr}' in output of '#{remote_cmd}', got: #{combined.inspect}"
    end
    combined
  end

  def verify_vagrant_box!(box_name, build_dir)
    host_cpu = RbConfig::CONFIG["host_cpu"].to_s.downcase
    is_arm_host = host_cpu.include?("arm") || host_cpu.include?("aarch64")

    reuse_dir = ENV["WINCMD_WIN_VM_DIR"]
    reuse_dir = nil if reuse_dir && reuse_dir.strip.empty?

    ephemeral = reuse_dir.nil?
    vm_dir = reuse_dir || Dir.mktmpdir("wincmd-bento-win-")
    if ephemeral
      ssh_port = find_free_port("127.0.0.1", 28_122)
      File.write(File.join(vm_dir, "Vagrantfile"), <<~RUBY)
        Vagrant.configure("2") do |config|
          config.vm.box = #{box_name.inspect}
          config.vm.communicator = "ssh"
          config.vm.network :forwarded_port, guest: 3389, host: 3389, id: "rdp", disabled: true
          config.vm.network :forwarded_port, guest: 5985, host: 5985, id: "winrm", disabled: true
          config.vm.provider :qemu do |qe|
            qe.ssh_port = #{ssh_port}
          end
          config.vm.synced_folder ".", "/vagrant", disabled: true
        end
      RUBY
    end

    puts "[win-bento] Booting #{box_name} in #{vm_dir}..."
    begin
      ok = system("vagrant", "up", "--provider=qemu", chdir: vm_dir)
      raise "vagrant up failed for #{box_name}" unless ok

      cfg_out, cfg_err, cfg_st = Open3.capture3("vagrant", "ssh-config", chdir: vm_dir)
      raise "vagrant ssh-config failed: #{cfg_err}" unless cfg_st.success?

      ssh_opts = parse_ssh_config(cfg_out)
      ssh_exec!(ssh_opts, 'powershell -NoProfile -Command "New-Item -ItemType Directory -Force -Path C:/wincmd_ci | Out-Null"')

      uploads = []
      if is_arm_host
        %w[fasmarm llvm].each do |tc|
          bin = File.join(build_dir, tc, "arm64", "WINCMD_ARM64.EXE")
          uploads << [bin, "C:/wincmd_ci/WINCMD_ARM64_#{tc.upcase}.EXE", "WINCMD"] if File.file?(bin)
        end
        %w[MEM.EXE HOSTNAME.EXE WHOAMI.EXE].each do |u|
          bin = %w[fasmarm llvm]
                .map { |tc| File.join(build_dir, tc, "arm64", u) }
                .find { |cand| File.file?(cand) }
          uploads << [bin, "C:/wincmd_ci/#{u}", nil] if bin
        end
      end
      %w[nasm fasm jwasm].each do |tc|
        b32 = File.join(build_dir, tc, "x86_32", "WINCMD32.EXE")
        b64 = File.join(build_dir, tc, "x86_64", "WINCMD64.EXE")
        uploads << [b32, "C:/wincmd_ci/WINCMD32_#{tc.upcase}.EXE", "WINCMD32"] if File.file?(b32)
        uploads << [b64, "C:/wincmd_ci/WINCMD64_#{tc.upcase}.EXE", "WINCMD64"] if File.file?(b64)
      end

      uploads.each do |local_bin, remote_path, _tag|
        scp_upload!(ssh_opts, local_bin, remote_path)
      end

      uploads.each do |_local_bin, remote_path, tag|
        next unless tag

        win_exe = remote_path.tr("/", BS)
        ssh_exec!(
          ssh_opts,
          %(cmd.exe /c "#{win_exe} /C VER & #{win_exe} /C SET /A X=6*7 & #{win_exe} /C ECHO BENTO_WIN_OK"),
          "BENTO_WIN_OK"
        )
      end

      has_arm64_utils = %w[fasmarm llvm].any? { |tc| File.file?(File.join(build_dir, tc, "arm64", "HOSTNAME.EXE")) }
      if is_arm_host && has_arm64_utils
        ssh_exec!(ssh_opts, %(cmd.exe /c "C:#{BS}wincmd_ci#{BS}MEM.EXE"), "MEMORY")
        ssh_exec!(ssh_opts, %(cmd.exe /c "C:#{BS}wincmd_ci#{BS}HOSTNAME.EXE"))
        ssh_exec!(ssh_opts, %(cmd.exe /c "C:#{BS}wincmd_ci#{BS}WHOAMI.EXE"))
      end
      puts "[win-bento][#{box_name}] PASS"
    ensure
      if ephemeral
        system("vagrant", "destroy", "-f", chdir: vm_dir)
        FileUtils.rm_rf(vm_dir)
      else
        system("vagrant", "halt", chdir: vm_dir)
      end
    end
  end

  def run!
    build_dir = File.expand_path(ENV.fetch("BUILD_DIR", File.join(Dir.pwd, "build")))
    skip_vagrant = ENV.fetch("WIN_BENTO_SKIP_VAGRANT", "0") == "1"

    verify_host_wine!(build_dir)
    if skip_vagrant
      puts "[win-bento] WIN_BENTO_SKIP_VAGRANT=1; skipping Vagrant Windows VM boot."
      return
    end

    boxes = registered_windows_boxes
    if boxes.empty?
      puts "[win-bento] No bento/windows-* QEMU Vagrant boxes registered; Host Wine checks passed."
      return
    end

    boxes.each { |box| verify_vagrant_box!(box, build_dir) }
  end
end

WinCmdWinBentoCI.run! if __FILE__ == $PROGRAM_NAME
