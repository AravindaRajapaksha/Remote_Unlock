package com.nuranova.phonekey.ui;

import android.app.AlertDialog;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.Fragment;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.nuranova.phonekey.MainActivity;
import com.nuranova.phonekey.PhoneKeyApplication;
import com.nuranova.phonekey.R;
import com.nuranova.phonekey.databinding.FragmentComputersBinding;
import com.nuranova.phonekey.databinding.ItemComputerCardBinding;
import com.nuranova.phonekey.model.PairedComputer;
import com.nuranova.phonekey.model.WindowsSessionState;
import com.nuranova.phonekey.network.PhoneKeyConnectionManager;
import com.nuranova.phonekey.protocol.IsoTimestampParser;
import com.nuranova.phonekey.protocol.ProtocolConstants;

import java.util.ArrayList;
import java.util.List;

/**
 * Displays paired Windows computers with live online/offline status, pinned key fingerprint,
 * rename, revoke, QR pairing launch, and explicit "Authorize Computer" flow (never claims unlock).
 */
public final class ComputersFragment extends Fragment {

    private FragmentComputersBinding binding;
    private ComputerAdapter adapter;
    private PhoneKeyConnectionManager mgr;

    @Nullable
    @Override
    public View onCreateView(
            @NonNull LayoutInflater inflater,
            @Nullable ViewGroup container,
            @Nullable Bundle savedInstanceState
    ) {
        binding = FragmentComputersBinding.inflate(inflater, container, false);
        return binding.getRoot();
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);

        MainActivity host = (MainActivity) requireActivity();
        mgr = ((PhoneKeyApplication) host.getApplication()).getConnectionManager();

        adapter = new ComputerAdapter(host);
        binding.rvComputers.setLayoutManager(new LinearLayoutManager(requireContext()));
        binding.rvComputers.setAdapter(adapter);

        binding.btnScanQrPair.setOnClickListener(v -> host.launchQrPairingScanner());
        binding.btnRefreshComputers.setOnClickListener(v -> mgr.refreshComputersFromServer());

        mgr.getPairedComputers().observe(getViewLifecycleOwner(), list -> {
            if (binding == null) return;
            adapter.submitList(list);
            binding.tvEmptyComputers.setVisibility(list.isEmpty() ? View.VISIBLE : View.GONE);
        });

        mgr.getConnectionState().observe(getViewLifecycleOwner(), snap -> {
            if (binding == null) return;
            adapter.notifyDataSetChanged();
        });

        mgr.getPairingFeedback().observe(getViewLifecycleOwner(), msg -> {
            if (binding == null) return;
            if (msg != null && !msg.trim().isEmpty()) {
                binding.tvPairingBanner.setText(msg);
                binding.tvPairingBanner.setVisibility(View.VISIBLE);
            } else {
                binding.tvPairingBanner.setVisibility(View.GONE);
            }
        });
    }

    private void showRenameDialog(@NonNull PairedComputer pc) {
        EditText input = new EditText(requireContext());
        input.setText(pc.getDisplayName());
        new AlertDialog.Builder(requireContext())
                .setTitle("Rename Computer")
                .setMessage("Update display name for " + pc.getDeviceId())
                .setView(input)
                .setPositiveButton("Rename", (d, w) -> {
                    String name = input.getText().toString().trim();
                    if (!name.isEmpty()) {
                        mgr.renamePairedComputer(pc.getDeviceId(), name);
                    }
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void showRevokeDialog(@NonNull PairedComputer pc) {
        new AlertDialog.Builder(requireContext())
                .setTitle("Revoke & Remove Computer")
                .setMessage("Remove '" + pc.getDisplayName() + "' (" + pc.getDeviceId()
                        + ") from trusted computers and revoke its pairing on the server?")
                .setPositiveButton("Revoke & Remove", (d, w) -> mgr.removeOrRevokeComputer(pc.getDeviceId(), true))
                .setNegativeButton("Cancel", null)
                .show();
    }

    private final class ComputerAdapter extends RecyclerView.Adapter<ComputerAdapter.Holder> {

        private final MainActivity host;
        private final List<PairedComputer> items = new ArrayList<>();

        ComputerAdapter(@NonNull MainActivity host) {
            this.host = host;
        }

        void submitList(@NonNull List<PairedComputer> next) {
            items.clear();
            items.addAll(next);
            notifyDataSetChanged();
        }

        @NonNull
        @Override
        public Holder onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
            ItemComputerCardBinding b = ItemComputerCardBinding.inflate(
                    LayoutInflater.from(parent.getContext()), parent, false
            );
            return new Holder(b);
        }

        @Override
        public void onBindViewHolder(@NonNull Holder holder, int position) {
            PairedComputer pc = items.get(position);
            holder.b.tvComputerName.setText(pc.getDisplayName());

            String badge = pc.isRevoked() ? "Revoked" : (pc.isOnline() ? "Online" : "Offline");
            holder.b.tvComputerOnlineBadge.setText(badge);
            holder.b.tvComputerOnlineBadge.setTextColor(ContextCompat.getColor(
                    requireContext(),
                    pc.isRevoked() ? R.color.state_error : (pc.isOnline() ? R.color.state_success : R.color.text_secondary)
            ));

            WindowsSessionState winSession = pc.isOnline() ? pc.getWindowsSessionState() : WindowsSessionState.UNKNOWN;
            holder.b.tvComputerSessionBadge.setText("Session: " + winSession.getDisplayLabel());
            int sessionColorRes = winSession == WindowsSessionState.LOCKED
                    ? R.color.state_warning
                    : (winSession == WindowsSessionState.UNLOCKED ? R.color.state_success : R.color.text_secondary);
            holder.b.tvComputerSessionBadge.setTextColor(ContextCompat.getColor(requireContext(), sessionColorRes));

            holder.b.tvComputerSecurityStatus.setText("Security: " + mgr.getConnectionSecuritySummary());

            String trustText = pc.isLocallyPinned() ? "Pinned Locally (Trusted)" : "Server Only (Re-pair via QR to Pin)";
            String lastComm = formatLastComm(pc);
            holder.b.tvComputerMeta.setText(
                    "ID: " + pc.getDeviceId() + "\n"
                            + "Pairing: " + trustText + "\n"
                            + "Last Communication: " + lastComm
            );
            holder.b.tvComputerFingerprint.setText("SHA-256: " + pc.getPublicKeyFingerprint());

            boolean canAuth = mgr.getCurrentConnectionSnapshot().webSocketAuthenticated
                    && pc.isLocallyPinned() && pc.isOnline() && pc.isEnabled() && !pc.isRevoked();
            holder.b.btnAuthorizeComputer.setText("Authenticate PC");
            holder.b.btnAuthorizeComputer.setEnabled(canAuth);
            holder.b.btnAuthorizeComputer.setAlpha(canAuth ? 1.0f : 0.45f);
            holder.b.btnAuthorizeComputer.setOnClickListener(v -> {
                mgr.selectComputer(pc.getDeviceId());
                host.navigateToTab("auth");
                mgr.requestAuthenticationForSelectedComputer(ProtocolConstants.PURPOSE_WORKSTATION_UNLOCK);
            });

            holder.b.btnRenameComputer.setEnabled(!pc.isRevoked());
            holder.b.btnRenameComputer.setOnClickListener(v -> showRenameDialog(pc));
            holder.b.btnRevokeComputer.setOnClickListener(v -> showRevokeDialog(pc));
        }

        @Override
        public int getItemCount() {
            return items.size();
        }

        @NonNull
        private String formatLastComm(@NonNull PairedComputer pc) {
            String iso = pc.getSessionStateUpdatedAtUtc() != null
                    ? pc.getSessionStateUpdatedAtUtc()
                    : pc.getLastSeenAtUtc();
            if (iso == null || iso.trim().isEmpty()) {
                return "Never";
            }
            try {
                return IsoTimestampParser.formatLocalShort(IsoTimestampParser.parseToEpochMillis(iso));
            } catch (Exception ignored) {
                return iso;
            }
        }

        final class Holder extends RecyclerView.ViewHolder {
            final ItemComputerCardBinding b;
            Holder(ItemComputerCardBinding b) {
                super(b.getRoot());
                this.b = b;
            }
        }
    }

    @Override
    public void onDestroyView() {
        super.onDestroyView();
        binding = null;
    }
}
